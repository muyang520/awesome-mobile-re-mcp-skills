#!/usr/bin/env python3
"""Production-Grade Test & Regression Suite for Awesome Mobile RE MCP & Skills v2.3.0.

Covers all 11 audit dimensions:
1. Lockfile (`dependencies.lock.json`), placeholder-free configs (`<=5` per scenario), and multi-client (`claude`, `vscode`, `codex` TOML) parity
2. All 9 `SKILL.md` frontmatters, relative links, and exact packer/framework signature counts (`18` + `6`)
3. Frida 17 JS syntax (`node --check`), zero deprecated `Memory.*` APIs, AND live V8 mock runtime execution of all 4 scripts
4. Positive binary fixtures: APK V1/V2/V3 `APK Sig Block 42`, stripped-section ARM64 ELF64, 32-bit ARM32 ELF32, iOS `.ipa` (`cryptid=1`), and 2-slice Universal Fat Mach-O (`0xCAFEBABE`)
5. Negative / corrupted binary fuzzing: non-ZIP APK, truncated ELF, invalid Mach-O magic, empty/missing HTTP packets -> zero tracebacks, stable exit codes (`2`/`3`), valid `--json` error objects
6. Windows GBK (`PYTHONUTF8` unset) subprocess UTF-8 safety test
7. Safe installer conflict refusal (`exit 2` without `--force`), timestamped `--force` backup & atomic replacement
8. Strict Doctor (`--strict` non-zero exit when requirement missing) & JSON-RPC 2.0 MCP stdio handshake smoke test
9. Markdown relative links, GFM TOC anchors, external link snapshot completeness, and zero commercial/promo strings
10. Read-only Android/Frida target inventory parsing, mobile-platform contracts, and no-device honesty
11. Auto-RE evidence bus closure, SHA-256 file-integrity detection, correlation linking, and structured JSON failures
"""
import glob
import importlib.util
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_text(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def gfm_slug(heading_text):
    s = heading_text.strip().lower()
    s = re.sub(r"`([^`]*)`", r"\1", s)
    s = re.sub(r"[^\w\u4e00-\u9fff\s-]", "", s)
    s = s.replace(" ", "-")
    return s


def env_without_pythonutf8():
    env = os.environ.copy()
    env.pop("PYTHONUTF8", None)
    env.pop("PYTHONIOENCODING", None)
    return env


class TestRepositoryV22(unittest.TestCase):
    def test_01_lockfile_no_placeholders_and_multiclient_parity(self):
        lock_path = os.path.join(REPO_ROOT, "configs", "dependencies.lock.json")
        lock = json.loads(read_text(lock_path))
        self.assertIn("servers", lock)
        self.assertIn("profiles", lock)
        self.assertIn("toolchain", lock)
        self.assertIn("profile_requirements", lock)
        self.assertIn("python", lock["toolchain"])
        self.assertIn("node", lock["toolchain"])
        self.assertEqual(lock["profile_requirements"]["ios-re"]["platforms"], ["Darwin"])
        self.assertEqual(lock["profile_requirements"]["ios-auto-re"]["platforms"], ["Darwin"])
        self.assertEqual(lock["profile_requirements"]["ios-jb-auto-re"]["platforms"], ["Darwin"])
        self.assertEqual(lock["servers"]["radare2"]["requires"]["radare2"], ">=6.2.6")
        self.assertEqual(lock["servers"]["cyberchef"]["requires"]["node"], ">=24.0.0,<27.0.0")

        # Enforce <= 5 servers on all scenario profiles (excluding 'full' reference dictionary)
        for prof in ("android-re", "ios-re", "android-auto-re", "ios-auto-re", "ios-jb-auto-re", "so-ollvm-crypto"):
            self.assertLessEqual(len(lock["profiles"][prof]), 5, f"Profile {prof} exceeds 5-server budget")

        # Enforce pinned versions / commit SHAs & zero /PATH/TO or YOUR_* placeholders
        banned_placeholders = ["/PATH/TO", "YOUR_DEVICE_SERIAL", "YOUR_TOKEN_HERE"]
        for sname, spec in lock["servers"].items():
            raw_spec = json.dumps(spec)
            for bp in banned_placeholders:
                self.assertNotIn(bp, raw_spec, f"Placeholder {bp} found in lockfile server {sname}")
            if spec["source"] == "pypi":
                self.assertTrue(any("==" in a for a in spec["args"]), f"Unpinned PyPI arg in {sname}")
            elif spec["source"] == "npm":
                pinned_package = "{}@{}".format(spec["package"], spec["version"])
                self.assertIn(pinned_package, spec["args"], f"Unpinned npm arg in {sname}")
            elif spec["source"] == "git":
                self.assertRegex(spec["commit"], r"^[0-9a-f]{40}$", f"Unpinned git SHA in {sname}")
                self.assertTrue(any(spec["commit"] in a for a in spec["args"]), f"Git SHA missing in args for {sname}")

        # Verify committed static configs match `install.py --render-mcp` byte-for-byte
        installer = os.path.join(REPO_ROOT, "install.py")
        checks = [
            ("android-re", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.android-re.json")),
            ("ios-re", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.ios-re.json")),
            ("android-auto-re", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.android-auto-re.json")),
            ("ios-auto-re", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.ios-auto-re.json")),
            ("ios-jb-auto-re", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.ios-jb-auto-re.json")),
            ("so-ollvm-crypto", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.so-ollvm-crypto.json")),
            ("full", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.full.json")),
            ("android-re", "vscode", os.path.join(REPO_ROOT, "configs", "vscode", "mcp.android-re.json")),
            ("android-auto-re", "vscode", os.path.join(REPO_ROOT, "configs", "vscode", "mcp.android-auto-re.json")),
            ("ios-auto-re", "vscode", os.path.join(REPO_ROOT, "configs", "vscode", "mcp.ios-auto-re.json")),
            ("ios-jb-auto-re", "vscode", os.path.join(REPO_ROOT, "configs", "vscode", "mcp.ios-jb-auto-re.json")),
            ("android-re", "codex", os.path.join(REPO_ROOT, "configs", "codex", "config.android-re.toml")),
            ("android-auto-re", "codex", os.path.join(REPO_ROOT, "configs", "codex", "config.android-auto-re.toml")),
            ("ios-auto-re", "codex", os.path.join(REPO_ROOT, "configs", "codex", "config.ios-auto-re.toml")),
            ("ios-jb-auto-re", "codex", os.path.join(REPO_ROOT, "configs", "codex", "config.ios-jb-auto-re.toml")),
        ]
        for prof, client, committed_path in checks:
            rendered = subprocess.check_output(
                [sys.executable, installer, "--render-mcp", "--profile", prof, "--client", client],
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(rendered, read_text(committed_path), f"Drift in {committed_path}")
            for bp in banned_placeholders:
                self.assertNotIn(bp, rendered)

    def test_02_skills_frontmatter_and_signature_counts_match_docs(self):
        skill_mds = sorted(glob.glob(os.path.join(REPO_ROOT, "skills", "*", "SKILL.md")))
        self.assertEqual(len(skill_mds), 9)
        for smd in skill_mds:
            folder = os.path.basename(os.path.dirname(smd))
            txt = read_text(smd)
            self.assertTrue(txt.startswith("---\n"))
            fm = txt.split("---")[1]
            self.assertRegex(fm, rf"(?m)^name:\s*{re.escape(folder)}\s*$")
            self.assertIn("description:", fm)
            for rel in re.findall(r"\]\((\./[^)#]+)\)", txt):
                resolved = os.path.normpath(os.path.join(os.path.dirname(smd), rel))
                self.assertTrue(os.path.exists(resolved), f"Broken link {rel} in {smd}")

        orchestrator_dir = os.path.join(REPO_ROOT, "skills", "mobile-auto-re-orchestrator")
        orchestrator_skill = read_text(os.path.join(orchestrator_dir, "SKILL.md"))
        ios_flow = read_text(os.path.join(orchestrator_dir, "references", "ios-full-flow.md"))
        self.assertIn("./references/ios-full-flow.md", orchestrator_skill)
        for required in [
            "macho_ipa_triage.py",
            "cryptid",
            "Certificate Trust Settings",
            "NSURLSession",
            "setValue:forHTTPHeaderField:",
            "image list -o -f",
            "mobile-mcp",
            "frida-ls-devices",
            "frida-ps -Uai",
            "artifact",
            "traffic",
            "dynamic",
            "verification",
        ]:
            self.assertIn(required, ios_flow, f"Missing iOS full-flow contract: {required}")

        # Verify exact packer (18) & framework (6) signature counts match README claims
        apk_script = os.path.join(REPO_ROOT, "skills", "android-dex-unpacking", "scripts", "apk_packer_detector.py")
        spec = importlib.util.spec_from_file_location("apk_packer_detector", apk_script)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(len(mod.PACKER_SIGNATURES), 18)
        self.assertEqual(len(mod.FRAMEWORK_SIGNATURES), 6)

    def test_03_frida17_js_syntax_lint_and_v8_mock_execution(self):
        js_files = sorted(glob.glob(os.path.join(REPO_ROOT, "skills", "*", "scripts", "*.js")))
        self.assertEqual(len(js_files), 8)
        banned_frida16 = [
            "Memory.readUtf8String",
            "Memory.readCString",
            "Memory.readByteArray",
            "Memory.writeByteArray",
            "Memory.readPointer",
            "Memory.readU32",
            "Module.findExportByName",
        ]
        for js in js_files + [os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy", "frida_ui_agent.js")]:
            src = read_text(js)
            for bad in banned_frida16:
                self.assertNotIn(bad, src, f"Removed/deprecated Frida 17 API {bad} in {js}")

        # Also lint all fenced JavaScript/JS blocks inside SKILL.md and references/*.md
        skill_docs = sorted(
            glob.glob(os.path.join(REPO_ROOT, "skills", "*", "SKILL.md"))
            + glob.glob(os.path.join(REPO_ROOT, "skills", "*", "references", "*.md"))
        )
        for doc in skill_docs:
            doc_txt = read_text(doc)
            for block in re.findall(r"```(?:javascript|js)\s*\n(.*?)```", doc_txt, flags=re.S):
                for bad in banned_frida16:
                    self.assertNotIn(bad, block, f"Removed/deprecated Frida 17 API {bad} in fenced JS of {doc}")

        node_bin = shutil.which("node")
        if node_bin:
            harness = r"""
            const fs = require('fs');
            const vm = require('vm');
            const file = process.argv[1];
            const targetPlatform = process.argv[2] || 'linux';
            const code = fs.readFileSync(file, 'utf8');
            let hookedCount = 0;

            const fakePtr = (v) => {
              const num = typeof v === 'string' ? parseInt(v, 16) || 0 : Number(v || 0);
              return {
                _v: num,
                isNull: () => num === 0,
                add: (delta) => fakePtr(num + (typeof delta === 'object' && delta ? delta._v : Number(delta || 0))),
                sub: (delta) => fakePtr(num - (typeof delta === 'object' && delta ? delta._v : Number(delta || 0))),
                compare: (other) => {
                  const ov = typeof other === 'object' && other ? other._v : Number(other || 0);
                  return num === ov ? 0 : (num > ov ? 1 : -1);
                },
                readPointer: () => fakePtr(0x70001000),
                readCString: () => 'demoSym',
                readUtf8String: () => targetPlatform === 'darwin'
                  ? '/private/var/containers/Bundle/Application/Demo.app/Demo'
                  : '/data/app/com.demo/lib/arm64/libsec.so',
                readByteArray: (len) => new Uint8Array(Math.min(len || 4, 16)).buffer,
                readU32: () => (num === 0x104000000 ? 0xfeedfacf : (num === 0x104000010 ? 1 : (num === 0x104000014 ? 24 : (num === 0x104000020 ? 0x2c : (num === 0x104000024 ? 24 : 0))))),
                readS32: () => 1,
                readUInt: () => 16,
                writeU32: () => {},
                writePointer: () => {},
                toInt32: () => 1,
                strip: () => fakePtr(Number(BigInt(Math.max(0, num)) & 0x0000ffffffffffffn)),
                replace: () => {},
                toString: () => '0x' + Math.max(0, num).toString(16)
              };
            };

            const isDarwin = targetPlatform === 'darwin';
            const fakeMod = {
              name: isDarwin ? 'DemoApp' : 'libsec.so',
              path: isDarwin
                ? '/private/var/containers/Bundle/Application/UUID/DemoApp.app/DemoApp'
                : '/data/app/com.demo/lib/arm64/libsec.so',
              base: fakePtr(isDarwin ? 0x104000000 : 0x70000000),
              size: 0x4000,
              findExportByName: () => fakePtr(isDarwin ? 0x104000100 : 0x70000100),
              enumerateSymbols: () => [{ name: '_ZN3art3JNI15RegisterNativesEP7_JNIEnv', address: fakePtr(0x70000200) }],
              enumerateRanges: () => [{ base: fakePtr(isDarwin ? 0x104000000 : 0x70000000), size: 0x1000 }]
            };

            const fakeFwMod = {
              name: 'App',
              path: '/private/var/containers/Bundle/Application/UUID/DemoApp.app/Frameworks/App.framework/App',
              base: fakePtr(0x108000000),
              size: 0x4000,
              findExportByName: () => fakePtr(0x108000100),
              enumerateSymbols: () => [],
              enumerateRanges: () => [{ base: fakePtr(0x108000000), size: 0x1000 }]
            };

            const fakeMethod = { implementation: fakePtr(0x104000300) };
            const fakeObjCClass = {
              $ownMethods: ['- signWithParams:'],
              '- signWithParams:': fakeMethod,
              '- dataTaskWithRequest:completionHandler:': fakeMethod,
              '- dataTaskWithRequest:': fakeMethod,
              '- uploadTaskWithRequest:fromData:completionHandler:': fakeMethod,
              '- downloadTaskWithRequest:completionHandler:': fakeMethod,
              '- setValue:forHTTPHeaderField:': fakeMethod,
              '- addValue:forHTTPHeaderField:': fakeMethod,
              '- setAllHTTPHeaderFields:': fakeMethod,
              '- evaluateServerTrust:forDomain:': fakeMethod,
              '- fileExistsAtPath:': fakeMethod,
              '- fileExistsAtPath:isDirectory:': fakeMethod,
              '- canOpenURL:': fakeMethod,
            };

            const sandbox = {
              console: { log: () => {} },
              ptr: fakePtr,
              setImmediate: (fn) => fn(),
              setInterval: () => 1,
              clearInterval: () => {},
              rpc: { exports: {} },
              Memory: {
                scanSync: () => [{ address: fakePtr(isDarwin ? 0x104000500 : 0x70000500) }],
                allocUtf8String: () => fakePtr(0x104000900)
              },
              Interceptor: { attach: () => { hookedCount++; } },
              Process: {
                id: 4242,
                arch: 'arm64',
                platform: targetPlatform,
                pointerSize: 8,
                findModuleByName: (n) => (n === 'App' ? fakeFwMod : fakeMod),
                getModuleByName: (n) => (n === 'App' ? fakeFwMod : fakeMod),
                findModuleByAddress: (a) => (a && a._v >= 0x108000000 ? fakeFwMod : fakeMod),
                enumerateModules: () => [fakeMod]
              },
              ObjC: {
                available: isDarwin,
                classes: {
                  NSURLSession: fakeObjCClass,
                  NSMutableURLRequest: fakeObjCClass,
                  AFSecurityPolicy: fakeObjCClass,
                  NSFileManager: fakeObjCClass,
                  UIApplication: fakeObjCClass,
                  TargetSignManager: fakeObjCClass
                },
                Object: function() { return { toString: () => 'mockObj' }; },
                selectorAsString: () => 'mockSel:'
              },
              Java: {
                available: !isDarwin,
                vm: { tryGetEnv: () => ({ getClassName: () => 'com.demo.Sign' }) },
                classFactory: { loader: null },
                perform: (fn) => fn(),
                array: (_t, arr) => arr,
                enumerateClassLoaders: (cb) => { cb.onComplete(); },
                use: () => ({
                  currentPackageName: () => 'com.demo.app',
                  SDK_INT: { value: 34 },
                  getProperty: { overload: () => ({ implementation: null, call: () => null }) },
                  hasTransport: { overload: () => ({ implementation: null, call: () => false }) },
                  getStackTraceString: () => '',
                  $new: () => ({})
                })
              }
            };
            vm.runInNewContext(code, sandbox, { filename: file });
            const ex = sandbox.rpc.exports || {};
            if (isDarwin && file.includes('frida17_ios_runtime_inspector')) {
              const mods = ex.inspectAppModules();
              if (!Array.isArray(mods) || mods.length !== 1 || mods[0].cryptid !== 0) {
                throw new Error('Unexpected inspectAppModules output: ' + JSON.stringify(mods));
              }
              if (ex.findClasses('TargetSign').length !== 1) throw new Error('findClasses failed');
              if (ex.listMethods('TargetSignManager').length !== 1) throw new Error('listMethods failed');
              if (ex.idaToRuntime('DemoApp', '0x100001234') !== '0x104001234') throw new Error('idaToRuntime failed');
              const back = ex.runtimeToIda('0x104001234');
              if (!back || back.idaAddr !== '0x100001234') throw new Error('runtimeToIda failed');
              if (ex.idaToRuntime('App', '0x1234') !== '0x108001234') throw new Error('framework idaToRuntime failed');
              const fwBack = ex.runtimeToIda('0x108001234');
              if (!fwBack || fwBack.idaAddr !== '0x1234') throw new Error('framework runtimeToIda failed: ' + JSON.stringify(fwBack));
            }
            if (isDarwin && file.includes('frida17_ios_anti_detect')) {
              if (ex.getMode() !== 'probe' || ex.setMode('bypass') !== 'bypass') throw new Error('mode toggle failed');
              if (hookedCount < 7) throw new Error('Expected iOS anti-detect hooks to install');
            }
            if (isDarwin && file.includes('frida17_ios_crypto_tracer') && hookedCount < 20) {
              throw new Error('Expected iOS crypto + streaming + SecKey hooks to install, got ' + hookedCount);
            }
            if (isDarwin && file.includes('frida17_ios_network_and_pinning') && hookedCount < 9) {
              throw new Error('Expected iOS network/pinning hooks to install, got ' + hookedCount);
            }
            """
            for js in js_files:
                chk = subprocess.run([node_bin, "--check", js], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stderr)
                for plat in ("linux", "darwin"):
                    run = subprocess.run([node_bin, "-e", harness, js, plat], capture_output=True, text=True)
                    self.assertEqual(run.returncode, 0, f"V8 mock execution failed for {js} ({plat}): {run.stderr}")
            ui_agent = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy", "frida_ui_agent.js")
            chk_ui = subprocess.run([node_bin, "--check", ui_agent], capture_output=True, text=True)
            self.assertEqual(chk_ui.returncode, 0, chk_ui.stderr)
            run_ui = subprocess.run([node_bin, "-e", harness, ui_agent, "darwin"], capture_output=True, text=True)
            self.assertEqual(run_ui.returncode, 0, f"V8 mock execution failed for frida_ui_agent.js: {run_ui.stderr}")

    def test_04_apk_triage_and_windows_default_encoding(self):
        script = os.path.join(REPO_ROOT, "skills", "android-dex-unpacking", "scripts", "apk_packer_detector.py")
        with tempfile.TemporaryDirectory() as td:
            raw_zip = os.path.join(td, "base.zip")
            with zipfile.ZipFile(raw_zip, "w") as zf:
                zf.writestr("META-INF/CERT.RSA", b"dummy")
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 120)
                zf.writestr("lib/arm64-v8a/libjiagu_a64.so", b"\x7fELF" + b"\x00" * 64)
                zf.writestr("assets/index.android.bundle", b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + struct.pack("<I", 94))

            raw_bytes = read_bytes(raw_zip)
            eocd_pos = raw_bytes.rfind(b"PK\x05\x06")
            cd_offset = struct.unpack_from("<I", raw_bytes, eocd_pos + 16)[0]
            # Include a large padding pair (4 KB) + V2 + V3 inside APK Sig Block 42
            pair_pad = struct.pack("<QI", 4100, 0x42726577) + (b"\x00" * 4096)
            pair_v2 = struct.pack("<QI", 8, 0x7109871A) + b"V2OK"
            pair_v3 = struct.pack("<QI", 8, 0xF05368C0) + b"V3OK"
            pairs = pair_pad + pair_v2 + pair_v3
            block_size_field = len(pairs) + 8 + 16
            sig_block = struct.pack("<Q", block_size_field) + pairs + struct.pack("<Q", block_size_field) + b"APK Sig Block 42"

            new_cd_offset = cd_offset + len(sig_block)
            patched_eocd = raw_bytes[eocd_pos : eocd_pos + 16] + struct.pack("<I", new_cd_offset) + raw_bytes[eocd_pos + 20 :]
            signed_apk = os.path.join(td, "signed_packed.apk")
            with open(signed_apk, "wb") as f:
                f.write(raw_bytes[:cd_offset] + sig_block + raw_bytes[cd_offset:eocd_pos] + patched_eocd)

            # Run WITHOUT PYTHONUTF8 in env to verify Windows cp936 GBK immunity!
            out = subprocess.check_output(
                [sys.executable, script, signed_apk, "--json"],
                text=True,
                encoding="utf-8",
                env=env_without_pythonutf8(),
            )
            rep = json.loads(out)
            self.assertTrue(rep["ok"])
            self.assertIn("V2 (APK Signature Scheme v2)", rep["signing_schemes"])
            self.assertIn("V3 (APK Signature Scheme v3)", rep["signing_schemes"])
            self.assertIn("360 Jiagu (奇虎360加固)", rep["detected_packers"])
            self.assertIn("React Native Hermes Bytecode (.hbc)", rep["detected_frameworks"])

    def test_05_elf64_and_elf32_triage(self):
        script = os.path.join(REPO_ROOT, "skills", "so-jni-triage", "scripts", "elf_so_triage.py")
        with tempfile.TemporaryDirectory() as td:
            # 1) ELF64 stripped sections + RWX PT_LOAD + DT_INIT_ARRAY + AES S-Box
            e_ident64 = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
            ehdr64 = e_ident64 + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
            dyn_off = 256
            ia_off = 320
            dyn64 = struct.pack("<qQ", 25, ia_off) + struct.pack("<qQ", 27, 8) + struct.pack("<qQ", 0, 0)
            ph_load64 = struct.pack("<IIQQQQQQ", 1, 7, 0, 0, 0, 512, 512, 0x1000)
            ph_dyn64 = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn64), len(dyn64), 8)
            buf64 = bytearray(512)
            buf64[0:64] = ehdr64
            buf64[64:120] = ph_load64
            buf64[120:176] = ph_dyn64
            buf64[dyn_off : dyn_off + len(dyn64)] = dyn64
            buf64[ia_off : ia_off + 8] = struct.pack("<Q", 0x401234)
            buf64[360 : 376] = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
            so64 = os.path.join(td, "lib64.so")
            with open(so64, "wb") as f:
                f.write(buf64)

            rep64 = json.loads(subprocess.check_output([sys.executable, script, so64, "--json"], text=True, encoding="utf-8"))
            self.assertEqual(rep64["bits"], 64)
            self.assertEqual(rep64["arch"], "ARM64 (AArch64)")
            self.assertIn("0x401234", rep64["init_constructors"])
            self.assertIn("AES Forward S-Box", rep64["crypto_constants"])

            # 2) ELF32 ARM32 (`ei_class=1`, `e_machine=40`) with DT_INIT_ARRAY
            e_ident32 = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
            ehdr32 = e_ident32 + struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, 52, 0, 0, 52, 32, 2, 40, 0, 0)
            dyn32 = struct.pack("<iI", 25, 240) + struct.pack("<iI", 27, 4) + struct.pack("<iI", 0, 0)
            ph_load32 = struct.pack("<IIIIIIII", 1, 0, 0, 0, 320, 320, 5, 0x1000)
            ph_dyn32 = struct.pack("<IIIIIIII", 2, 160, 160, 160, len(dyn32), len(dyn32), 6, 4)
            buf32 = bytearray(320)
            buf32[0:52] = ehdr32
            buf32[52:84] = ph_load32
            buf32[84:116] = ph_dyn32
            buf32[160 : 160 + len(dyn32)] = dyn32
            buf32[240:244] = struct.pack("<I", 0x08049000)
            so32 = os.path.join(td, "lib32.so")
            with open(so32, "wb") as f:
                f.write(buf32)

            rep32 = json.loads(subprocess.check_output([sys.executable, script, so32, "--json"], text=True, encoding="utf-8"))
            self.assertEqual(rep32["bits"], 32)
            self.assertEqual(rep32["arch"], "ARM32")
            self.assertIn("0x8049000", rep32["init_constructors"])

    def test_06_ios_ipa_and_universal_fat_macho(self):
        script = os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "macho_ipa_triage.py")
        with tempfile.TemporaryDirectory() as td:
            def make_macho64(cputype, cryptid, section_names=None, dylibs=None):
                cmds = []
                cmds.append(struct.pack("<IIIII", 0x2C, 24, 4096, 8192, cryptid) + b"\x00" * 4)
                if section_names:
                    seg_size = 72 + 80 * len(section_names)
                    seg_hdr = (
                        struct.pack("<II", 0x19, seg_size)
                        + b"__TEXT".ljust(16, b"\x00")
                        + struct.pack("<QQQQIIII", 0, 0, 0, 0, 0, 0, len(section_names), 0)
                    )
                    sects = b"".join(
                        sname.encode("ascii").ljust(16, b"\x00")
                        + b"__TEXT".ljust(16, b"\x00")
                        + b"\x00" * 48
                        for sname in section_names
                    )
                    cmds.append(seg_hdr + sects)
                for dl in dylibs or []:
                    raw_name = dl.encode("utf-8") + b"\x00"
                    pad = (8 - ((24 + len(raw_name)) % 8)) % 8
                    cmdsize = 24 + len(raw_name) + pad
                    cmds.append(struct.pack("<IIIIII", 0x0C, cmdsize, 24, 0, 0, 0) + raw_name + b"\x00" * pad)
                cmd_blob = b"".join(cmds)
                mh = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, len(cmds), len(cmd_blob), 0x200000, 0)
                return mh + cmd_blob

            # 1) Universal Fat Mach-O
            slice_x64 = make_macho64(0x01000007, 0)
            slice_arm64 = make_macho64(0x0100000C, 1)
            off1 = 64
            off2 = 64 + len(slice_x64)
            fat_hdr = (
                struct.pack(">II", 0xCAFEBABE, 2)
                + struct.pack(">IIIII", 0x01000007, 3, off1, len(slice_x64), 12)
                + struct.pack(">IIIII", 0x0100000C, 0, off2, len(slice_arm64), 12)
            )
            fat_buf = bytearray(off2 + len(slice_arm64))
            fat_buf[0 : len(fat_hdr)] = fat_hdr
            fat_buf[off1 : off1 + len(slice_x64)] = slice_x64
            fat_buf[off2 : off2 + len(slice_arm64)] = slice_arm64

            fat_path = os.path.join(td, "UniversalBinary")
            with open(fat_path, "wb") as f:
                f.write(fat_buf)

            rep = json.loads(subprocess.check_output([sys.executable, script, fat_path, "--json"], text=True, encoding="utf-8"))
            self.assertTrue(rep["ok"])
            self.assertTrue(rep["executable"]["fat_universal"])
            self.assertEqual(len(rep["executable"]["slices"]), 2)
            self.assertEqual(rep["executable"]["arch"], "ARM64")
            self.assertTrue(rep["executable"]["fairplay_encrypted"])

            # 2) Flutter IPA with decrypted main binary + encrypted embedded framework (cryptid=1)
            flutter_ipa = os.path.join(td, "FlutterDemo.ipa")
            plist_bytes = plistlib.dumps(
                {
                    "CFBundleIdentifier": "com.demo.flutter",
                    "CFBundleExecutable": "FlutterDemo",
                    "CFBundleShortVersionString": "2.3.0",
                    "MinimumOSVersion": "14.0",
                },
                fmt=plistlib.FMT_BINARY,
            )
            main_bin = make_macho64(0x0100000C, 0, section_names=["__objc_methname", "__swift5_types"])
            fw_flutter = make_macho64(0x0100000C, 0)
            fw_biz_enc = make_macho64(0x0100000C, 1)
            with zipfile.ZipFile(flutter_ipa, "w") as zf:
                zf.writestr("Payload/FlutterDemo.app/Info.plist", plist_bytes)
                zf.writestr("Payload/FlutterDemo.app/FlutterDemo", main_bin)
                zf.writestr("Payload/FlutterDemo.app/Frameworks/Flutter.framework/Flutter", fw_flutter)
                zf.writestr("Payload/FlutterDemo.app/Frameworks/App.framework/App", fw_flutter)
                zf.writestr("Payload/FlutterDemo.app/Frameworks/BizCrypto.framework/BizCrypto", fw_biz_enc)

            rep_fl = json.loads(
                subprocess.check_output(
                    [sys.executable, script, flutter_ipa, "--json"],
                    text=True,
                    encoding="utf-8",
                    env=env_without_pythonutf8(),
                )
            )
            self.assertTrue(rep_fl["ok"])
            self.assertEqual(rep_fl["primary_stack"], "flutter")
            self.assertFalse(rep_fl["executable"]["fairplay_encrypted"])
            self.assertTrue(rep_fl["any_fairplay_encrypted"])
            self.assertEqual(rep_fl["encrypted_frameworks"], ["BizCrypto.framework"])
            self.assertIn("flutter-https-capture", rep_fl["recommended_skills"])
            self.assertEqual(len(rep_fl["framework_reports"]), 3)

            # 3) Cross-engine IPA: UniApp + React Native Hermes (HBC v94) + encrypted Unity global-metadata.dat
            multi_ipa = os.path.join(td, "CrossEngine.ipa")
            plist_multi = plistlib.dumps(
                {
                    "CFBundleIdentifier": "com.demo.multi",
                    "CFBundleExecutable": "CrossEngine",
                    "CFBundleShortVersionString": "1.0.0",
                    "MinimumOSVersion": "13.0",
                },
                fmt=plistlib.FMT_BINARY,
            )
            with zipfile.ZipFile(multi_ipa, "w") as zf:
                zf.writestr("Payload/CrossEngine.app/Info.plist", plist_multi)
                zf.writestr("Payload/CrossEngine.app/CrossEngine", main_bin)
                zf.writestr("Payload/CrossEngine.app/Frameworks/DCUniBase.framework/DCUniBase", fw_flutter)
                zf.writestr("Payload/CrossEngine.app/Pandora/apps/__UNI__1234/www/app-service.js", b"console.log(1);")
                zf.writestr("Payload/CrossEngine.app/main.jsbundle", b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + struct.pack("<I", 94))
                zf.writestr("Payload/CrossEngine.app/Data/Managed/Metadata/global-metadata.dat", b"\xde\xad\xbe\xef" + b"\x00" * 16)

            rep_multi = json.loads(
                subprocess.check_output([sys.executable, script, multi_ipa, "--json"], text=True, encoding="utf-8")
            )
            stack_ids = {s["id"] for s in rep_multi["tech_stacks"]}
            self.assertIn("uniapp", stack_ids)
            self.assertIn("react-native-hermes", stack_ids)
            self.assertIn("unity-il2cpp", stack_ids)
            self.assertEqual(rep_multi["engine_artifacts"]["hermes_bytecode"]["hbc_version"], 94)
            self.assertTrue(rep_multi["engine_artifacts"]["unity_global_metadata"]["likely_encrypted"])
            self.assertIn("il2cpp-hermes-miniapp", rep_multi["recommended_skills"])

    def test_07_malformed_inputs_never_throw_raw_tracebacks(self):
        apk_cli = os.path.join(REPO_ROOT, "skills", "android-dex-unpacking", "scripts", "apk_packer_detector.py")
        elf_cli = os.path.join(REPO_ROOT, "skills", "so-jni-triage", "scripts", "elf_so_triage.py")
        ios_cli = os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "macho_ipa_triage.py")
        http_cli = os.path.join(REPO_ROOT, "skills", "protocol-sign-reconstruct", "scripts", "http_packet_differ.py")

        with tempfile.TemporaryDirectory() as td:
            bad_file = os.path.join(td, "corrupt.bin")
            with open(bad_file, "wb") as f:
                f.write(b"NOT_A_VALID_BINARY_HEADER_AT_ALL")
            trunc_elf = os.path.join(td, "trunc.so")
            with open(trunc_elf, "wb") as f:
                f.write(b"\x7fELF\x02\x01\x01\x00short")
            missing = os.path.join(td, "does_not_exist.bin")

            cases = [
                ([apk_cli, missing], 2),
                ([apk_cli, bad_file], 3),
                ([elf_cli, missing], 2),
                ([elf_cli, bad_file], 3),
                ([elf_cli, trunc_elf], 3),
                ([ios_cli, missing], 2),
                ([ios_cli, bad_file], 3),
                ([http_cli, missing, missing], 2),
                ([http_cli, bad_file], 2),
                ([http_cli, bad_file, bad_file], 3),
            ]
            for cmd_args, expected_rc in cases:
                # Text mode: clean [ERROR], zero Traceback
                proc = subprocess.run([sys.executable] + cmd_args, capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(proc.returncode, expected_rc, f"Unexpected rc for {cmd_args}: {proc.stderr}")
                self.assertNotIn("Traceback (most recent call last)", proc.stderr)
                self.assertIn("[ERROR]", proc.stderr)

                # JSON mode: structured error object
                proc_j = subprocess.run([sys.executable] + cmd_args + ["--json"], capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(proc_j.returncode, expected_rc)
                err_obj = json.loads(proc_j.stdout)
                self.assertFalse(err_obj["ok"])
                self.assertIn("error_code", err_obj)

    def test_08_safe_installer_conflict_protection_backup_and_doctor(self):
        installer = os.path.join(REPO_ROOT, "install.py")
        with tempfile.TemporaryDirectory() as td:
            ws = os.path.join(td, "proj")
            # 1) Fresh install succeeds
            r1 = subprocess.run(
                [sys.executable, installer, "--target", "workspace", "--dir", ws],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env_without_pythonutf8(),
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)

            # 2) Idempotent re-run succeeds without overwrite
            r2 = subprocess.run([sys.executable, installer, "--target", "workspace", "--dir", ws], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r2.returncode, 0)
            self.assertIn("[UP-TO-DATE]", r2.stdout)

            # 3) User modifies a skill file -> default install MUST refuse overwrite with exit code 2!
            tampered = os.path.join(ws, ".agents", "skills", "so-jni-triage", "USER_NOTE.md")
            with open(tampered, "w", encoding="utf-8") as f:
                f.write("custom user note")
            r3 = subprocess.run([sys.executable, installer, "--target", "workspace", "--dir", ws], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r3.returncode, 2)
            self.assertIn("[CONFLICT]", r3.stdout)
            self.assertTrue(os.path.exists(tampered))

            # 4) `--force --backup-dir` creates backup and atomically updates
            bak_dir = os.path.join(td, "backups")
            r4 = subprocess.run(
                [sys.executable, installer, "--target", "workspace", "--dir", ws, "--force", "--backup-dir", bak_dir],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r4.returncode, 0, r4.stderr)
            self.assertIn("[BACKUP]", r4.stdout)
            self.assertEqual(len(os.listdir(bak_dir)), 1)

            # 5) MCP JSON-RPC 2.0 stdio handshake smoke test succeeds
            r_doc = subprocess.run(
                [sys.executable, installer, "--doctor", "--smoke-mcp", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env_without_pythonutf8(),
            )
            self.assertEqual(r_doc.returncode, 0, r_doc.stderr)
            doc_json = json.loads(r_doc.stdout)
            self.assertTrue(doc_json["mcp_smoke_tests"]["mcp_stdio_framing_selftest"]["ok"])

            # 6) `--strict` exits non-zero when a required binary (e.g. empty PATH) is missing
            empty_env = {"PATH": os.path.dirname(sys.executable), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
            r_strict = subprocess.run(
                [sys.executable, installer, "--doctor", "--profile", "so-ollvm-crypto", "--strict"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=empty_env,
            )
            self.assertEqual(r_strict.returncode, 1)

            # 7) Android strict Doctor must report companion tools instead of a false green
            r_android = subprocess.run(
                [sys.executable, installer, "--doctor", "--profile", "android-re", "--strict", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=empty_env,
            )
            self.assertEqual(r_android.returncode, 1)
            android_report = json.loads(r_android.stdout)
            self.assertIn("jadx", android_report["failed_requirements"])
            self.assertIn("ida", android_report["failed_requirements"])

    def test_10_mcp_config_output_is_non_destructive_and_codex_is_managed(self):
        installer = os.path.join(REPO_ROOT, "install.py")
        with tempfile.TemporaryDirectory() as td:
            json_target = os.path.join(td, "nested", "mcp.json")
            os.makedirs(os.path.dirname(json_target), exist_ok=True)
            original_json = '{"mcpServers":{"custom":{"command":"custom-server"}}}\n'
            with open(json_target, "w", encoding="utf-8") as f:
                f.write(original_json)

            r_conflict = subprocess.run(
                [
                    sys.executable,
                    installer,
                    "--render-mcp",
                    "--profile",
                    "android-re",
                    "--client",
                    "claude",
                    "--output",
                    json_target,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r_conflict.returncode, 2)
            self.assertIn("[CONFLICT]", r_conflict.stderr)
            self.assertEqual(read_text(json_target), original_json)

            r_force = subprocess.run(
                [
                    sys.executable,
                    installer,
                    "--render-mcp",
                    "--profile",
                    "android-re",
                    "--client",
                    "claude",
                    "--output",
                    json_target,
                    "--force",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r_force.returncode, 0, r_force.stderr)
            rendered_json = json.loads(read_text(json_target))
            self.assertIn("jadx-mcp-server", rendered_json["mcpServers"])

            codex_target = os.path.join(td, "codex", "config.toml")
            os.makedirs(os.path.dirname(codex_target), exist_ok=True)
            with open(codex_target, "w", encoding="utf-8") as f:
                f.write('model = "gpt-existing"\n')

            codex_cmd = [
                sys.executable,
                installer,
                "--render-mcp",
                "--profile",
                "android-re",
                "--client",
                "codex",
                "--output",
                codex_target,
            ]
            r_merge = subprocess.run(codex_cmd, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r_merge.returncode, 0, r_merge.stderr)
            merged = read_text(codex_target)
            self.assertIn('model = "gpt-existing"', merged)
            self.assertEqual(merged.count("BEGIN awesome-mobile-re-mcp-skills managed block"), 1)
            self.assertIn('[mcp_servers."jadx-mcp-server"]', merged)

            r_merge_again = subprocess.run(codex_cmd, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r_merge_again.returncode, 0, r_merge_again.stderr)
            self.assertEqual(read_text(codex_target), merged)

            # A later user edit immediately after the managed block must keep a line break.
            with open(codex_target, "a", encoding="utf-8") as f:
                f.write('[user.trailing]\nanswer = 42\n')
            r_merge_with_trailing = subprocess.run(codex_cmd, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r_merge_with_trailing.returncode, 0, r_merge_with_trailing.stderr)
            merged_with_trailing = read_text(codex_target)
            self.assertIn("# END awesome-mobile-re-mcp-skills managed block\n[user.trailing]", merged_with_trailing)
            self.assertNotIn("# END awesome-mobile-re-mcp-skills managed block[user.trailing]", merged_with_trailing)
            self.assertIn("answer = 42", merged_with_trailing)

            conflict_target = os.path.join(td, "codex", "conflict.toml")
            conflict_text = 'model = "gpt-existing"\n\n[mcp_servers.frida]\ncommand = "old"\n'
            with open(conflict_target, "w", encoding="utf-8") as f:
                f.write(conflict_text)
            r_table_conflict = subprocess.run(
                [
                    sys.executable,
                    installer,
                    "--render-mcp",
                    "--profile",
                    "android-re",
                    "--client",
                    "codex",
                    "--output",
                    conflict_target,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r_table_conflict.returncode, 2)
            self.assertEqual(read_text(conflict_target), conflict_text)

            home = os.path.join(td, "home")
            os.makedirs(home, exist_ok=True)
            env = os.environ.copy()
            env["HOME"] = home
            env["USERPROFILE"] = home
            r_home = subprocess.run(
                [
                    sys.executable,
                    installer,
                    "--render-mcp",
                    "--profile",
                    "android-re",
                    "--client",
                    "codex",
                    "--output",
                    "~/.codex/config.toml",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
            )
            self.assertEqual(r_home.returncode, 0, r_home.stderr)
            self.assertTrue(os.path.isfile(os.path.join(home, ".codex", "config.toml")))
            self.assertFalse(os.path.exists(os.path.join(REPO_ROOT, "~")))

    def test_11_installer_failure_rolls_back_without_removing_target(self):
        module_path = os.path.join(REPO_ROOT, "install.py")
        spec = importlib.util.spec_from_file_location("installer_safety_under_test", module_path)
        installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(installer)

        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src")
            dst = os.path.join(td, "installed", "skill")
            backups = os.path.join(td, "backups")
            os.makedirs(src)
            os.makedirs(dst)
            with open(os.path.join(src, "a.txt"), "w", encoding="utf-8") as f:
                f.write("new content")
            with open(os.path.join(dst, "a.txt"), "w", encoding="utf-8") as f:
                f.write("old content")
            with open(os.path.join(dst, "USER_NOTE.md"), "w", encoding="utf-8") as f:
                f.write("keep me")

            # Conflict dry-run must not write or delete anything.
            self.assertFalse(installer.safe_atomic_install_dir(src, dst, force=False, dry_run=True))
            self.assertEqual(read_text(os.path.join(dst, "a.txt")), "old content")

            real_replace = installer.os.replace
            failed_once = {"value": False}
            failing_destination = os.path.abspath(os.path.join(dst, "a.txt"))

            def flaky_replace(source, destination):
                if not failed_once["value"] and os.path.abspath(destination) == failing_destination:
                    failed_once["value"] = True
                    raise PermissionError("simulated Windows directory watcher lock")
                return real_replace(source, destination)

            installer.os.replace = flaky_replace
            try:
                ok = installer.safe_atomic_install_dir(
                    src,
                    dst,
                    force=True,
                    backup_root=backups,
                    dry_run=False,
                )
            finally:
                installer.os.replace = real_replace

            self.assertTrue(failed_once["value"])
            self.assertFalse(ok)
            self.assertTrue(os.path.isdir(dst))
            self.assertEqual(read_text(os.path.join(dst, "a.txt")), "old content")
            self.assertEqual(read_text(os.path.join(dst, "USER_NOTE.md")), "keep me")
            self.assertEqual(len(os.listdir(backups)), 1)

    def test_12_atomic_config_write_and_plugin_manifest_parity(self):
        module_path = os.path.join(REPO_ROOT, "install.py")
        spec = importlib.util.spec_from_file_location("installer_atomic_write_under_test", module_path)
        installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(installer)

        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "config.toml")
            with open(target, "w", encoding="utf-8") as f:
                f.write("existing\n")

            real_replace = installer.os.replace
            installer.os.replace = lambda _src, _dst: (_ for _ in ()).throw(OSError("simulated replace failure"))
            try:
                with self.assertRaises(OSError):
                    installer.atomic_write_text(target, "replacement\n")
            finally:
                installer.os.replace = real_replace
            self.assertEqual(read_text(target), "existing\n")

        root_manifest = json.loads(read_text(os.path.join(REPO_ROOT, "plugin.json")))
        claude_manifest = json.loads(read_text(os.path.join(REPO_ROOT, ".claude-plugin", "plugin.json")))
        for field in (
            "name",
            "displayName",
            "version",
            "description",
            "logo",
            "author",
            "homepage",
            "repository",
            "suggestedPrompts",
        ):
            self.assertEqual(claude_manifest.get(field), root_manifest.get(field), f"Plugin manifest drift: {field}")

    def test_13_device_inventory_parsing_and_no_target_contract(self):
        module_path = os.path.join(REPO_ROOT, "install.py")
        spec = importlib.util.spec_from_file_location("installer_device_inventory_under_test", module_path)
        installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(installer)

        adb_output = (
            "List of devices attached\n"
            "R58M1234 device usb:1-1 product:panther model:Pixel_7 device:panther transport_id:1\n"
            "192.168.1.9:5555 device product:panther_global model:Pixel_7 device:panther transport_id:2\n"
            "emulator-5554 offline transport_id:3\n"
            "ZY22UNAUTH unauthorized usb:1-2 product:panther model:Pixel_7 device:panther transport_id:4\n"
        )
        parsed = installer.parse_adb_devices(adb_output)
        self.assertEqual(len(parsed), 4)
        self.assertEqual(parsed[0]["connection"], "usb")
        self.assertEqual(parsed[1]["connection"], "network")
        self.assertEqual(parsed[2]["state"], "offline")
        self.assertEqual(parsed[3]["state"], "unauthorized")

        props = installer.parse_android_getprop(
            "[ro.product.manufacturer]: [Google]\n"
            "[ro.product.model]: [Pixel 7]\n"
            "[ro.build.version.release]: [15]\n"
            "[ro.build.version.sdk]: [35]\n"
            "[ro.product.cpu.abi]: [arm64-v8a]\n"
            "[ro.debuggable]: [0]\n"
            "[ro.secure]: [1]\n"
        )
        self.assertEqual(props["ro.build.version.sdk"], "35")

        frida_output = (
            "Id                                  Type    Name\n"
            "-------------------------------------------------------\n"
            "local                               local   Local System\n"
            "00008030-001A2B3C4D5E6F70           usb    iPhone 15\n"
            "R58M1234                            usb    Pixel 7\n"
        )
        frida_devices = installer.parse_frida_ls_devices(frida_output)
        self.assertEqual(len(frida_devices), 3)
        self.assertEqual(frida_devices[1]["type"], "usb")

        def completed(stdout="", returncode=0, stderr=""):
            return mock.Mock(returncode=returncode, stdout=stdout, stderr=stderr)

        def fake_which(name):
            if name == "adb":
                return "C:/tools/adb.exe"
            if name == "frida-ls-devices":
                return "C:/tools/frida-ls-devices.exe"
            return None

        def fake_run(command, **kwargs):
            joined = " ".join(command)
            if command[-2:] == ["devices", "-l"]:
                return completed(adb_output)
            if joined.endswith(" shell getprop"):
                return completed(
                    "[ro.product.manufacturer]: [Google]\n"
                    "[ro.product.model]: [Pixel 7]\n"
                    "[ro.build.version.release]: [15]\n"
                    "[ro.build.version.sdk]: [35]\n"
                    "[ro.product.cpu.abi]: [arm64-v8a]\n"
                    "[ro.product.cpu.abilist]: [arm64-v8a,armeabi-v7a]\n"
                    "[ro.build.type]: [user]\n"
                    "[ro.debuggable]: [0]\n"
                    "[ro.secure]: [1]\n"
                )
            if "for p in /system/bin/su" in joined:
                return completed("/system/xbin/su\n")
            if "if [ -e /data/local/tmp/frida-server ]" in joined:
                return completed("17.14.1\n")
            if command[0].endswith("frida-ls-devices.exe"):
                return completed(frida_output)
            return completed("", returncode=1, stderr="unexpected command")

        with mock.patch.object(installer.shutil, "which", side_effect=fake_which):
            with mock.patch.object(installer.subprocess, "run", side_effect=fake_run):
                report = installer.build_device_inventory()

        self.assertTrue(report["ok"])
        self.assertTrue(report["read_only"])
        self.assertEqual(len(report["android_devices"]), 2)
        self.assertEqual(len(report["android_adb_entries"]), 4)
        self.assertEqual(len(report["ios_devices"]), 1)
        self.assertEqual(report["android_devices"][0]["properties"]["sdk"], 35)
        self.assertTrue(report["android_devices"][0]["root"]["su_detected"])
        self.assertEqual(report["android_devices"][0]["frida_server"]["version"], "17.14.1")
        self.assertEqual(report["ios_devices"][0]["classification"], "ios")
        self.assertEqual(report["targets_detected"], 3)
        json.dumps(report)

        with mock.patch.object(installer.shutil, "which", return_value=None):
            empty_report = installer.build_device_inventory()
        self.assertEqual(empty_report["android_devices"], [])
        self.assertEqual(empty_report["android_adb_entries"], [])
        self.assertEqual(empty_report["ios_devices"], [])
        self.assertEqual(empty_report["targets_detected"], 0)
        self.assertIn("No authorized Android ADB target", empty_report["hint"])

        unauthorized_adb_output = (
            "List of devices attached\n"
            "ZY22UNAUTH unauthorized usb:1-2 product:panther model:Pixel_7 device:panther transport_id:4\n"
        )

        def fake_run_unauthorized(command, **kwargs):
            if command[-2:] == ["devices", "-l"]:
                return completed(unauthorized_adb_output)
            if command[0].endswith("frida-ls-devices.exe"):
                return completed("Id Type Name\n")
            return completed("", returncode=1, stderr="unexpected command")

        with mock.patch.object(installer.shutil, "which", side_effect=fake_which):
            with mock.patch.object(installer.subprocess, "run", side_effect=fake_run_unauthorized):
                unauthorized_report = installer.build_device_inventory()
        self.assertEqual(unauthorized_report["android_devices"], [])
        self.assertEqual(unauthorized_report["android_adb_entries"][0]["state"], "unauthorized")
        self.assertEqual(unauthorized_report["targets_detected"], 0)
        self.assertIn("unauthorized", unauthorized_report["hint"].lower())

    def test_14_auto_re_evidence_bus_closure_and_integrity(self):
        bus = os.path.join(
            REPO_ROOT,
            "skills",
            "mobile-auto-re-orchestrator",
            "scripts",
            "evidence_bus.py",
        )

        def run_bus(*args, expected_code=0):
            proc = subprocess.run(
                [sys.executable, bus] + list(args),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, expected_code, proc.stdout + proc.stderr)
            try:
                return json.loads(proc.stdout)
            except json.JSONDecodeError:
                self.fail("evidence_bus emitted non-JSON output:\n{}".format(proc.stdout))

        def append(root, stage, kind, correlation_id, file_path=None, ingest=False, data=None):
            args = [
                "append",
                "--root",
                root,
                "--stage",
                stage,
                "--kind",
                kind,
                "--correlation-id",
                correlation_id,
            ]
            if file_path:
                args.extend(["--file", file_path])
            if ingest:
                args.append("--ingest")
            for key, value in (data or {}).items():
                args.extend(["--data", "{}={}".format(key, value)])
            return run_bus(*args)

        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "target.apk")
            screen = os.path.join(td, "screen.png")
            traffic = os.path.join(td, "traffic.http")
            dynamic = os.path.join(td, "hook.json")
            for path, payload in (
                (target, b"PK\x03\x04demo-apk"),
                (screen, b"\x89PNG\r\n\x1a\nscreen"),
                (traffic, b"POST /api/login HTTP/1.1\r\nHost: test.local\r\n\r\n"),
                (dynamic, b'{"plaintext":"demo","signature":"abc123"}'),
            ):
                with open(path, "wb") as handle:
                    handle.write(payload)

            root = os.path.join(td, "evidence-complete")
            init = run_bus(
                "init",
                "--root",
                root,
                "--case-id",
                "case-complete",
                "--target",
                target,
                "--scope",
                "authorized local fixture",
            )
            self.assertTrue(init["ok"])
            self.assertEqual(init["target"]["size"], os.path.getsize(target))
            self.assertEqual(init["correlated_stages"], list(init["required_stages"]))

            correlation = "journey-login-01"
            append(root, "artifact", "apk-baseline", correlation, target)
            append(root, "screen", "screenshot-before", correlation, screen, ingest=True)
            append(root, "screen", "screenshot-after", correlation, screen, ingest=True)
            append(root, "traffic", "http-window", correlation, traffic, ingest=True)
            append(
                root,
                "static",
                "jadx-call-site",
                correlation,
                data={"class": "com.example.SignUtil", "method": "sign"},
            )
            append(root, "dynamic", "frida-vector", correlation, dynamic, ingest=True)
            append(
                root,
                "verification",
                "exact-match",
                correlation,
                data={"expected": "abc123", "actual": "abc123"},
            )

            complete = run_bus("validate", "--root", root)
            self.assertTrue(complete["ok"])
            self.assertTrue(complete["complete"])
            self.assertEqual(complete["missing_stages"], [])
            self.assertEqual(complete["verified_correlation_ids"], [correlation])
            self.assertEqual(complete["event_count"], 7)
            self.assertEqual(complete["correlated_stages"], complete["required_stages"])

            listed = run_bus("list", "--root", root, "--correlation-id", correlation)
            self.assertEqual(listed["event_count"], 7)
            screen_events = [event for event in listed["events"] if event["kind"] == "screenshot-after"]
            self.assertEqual(len(screen_events), 1)
            screen_path = os.path.join(root, screen_events[0]["file"]["path"])
            with open(screen_path, "wb") as handle:
                handle.write(b"tampered")
            tampered = run_bus("validate", "--root", root, expected_code=1)
            self.assertFalse(tampered["complete"])
            self.assertIn("sha256_mismatch", [error["code"] for error in tampered["errors"]])

        with tempfile.TemporaryDirectory() as td:
            root = os.path.join(td, "evidence-incomplete")
            run_bus("init", "--root", root, "--case-id", "case-incomplete")
            append(root, "screen", "screenshot", "journey-missing", data={"note": "only screen"})
            incomplete = run_bus("validate", "--root", root, expected_code=1)
            self.assertFalse(incomplete["complete"])
            self.assertIn("traffic", incomplete["missing_stages"])
            self.assertIn("static", incomplete["missing_stages"])
            self.assertIn("dynamic", incomplete["missing_stages"])
            self.assertIn("verification", incomplete["missing_stages"])

        with tempfile.TemporaryDirectory() as td:
            root = os.path.join(td, "evidence-mismatch")
            run_bus("init", "--root", root, "--case-id", "case-mismatch")
            correlation = "journey-mismatch"
            append(root, "artifact", "apk-baseline", correlation, data={"package": "com.example.app"})
            append(root, "screen", "screenshot", correlation, data={"screen": "account-page"})
            append(root, "traffic", "http-window", correlation, data={"path": "/api/account"})
            append(root, "static", "jadx-call-site", correlation, data={"method": "sign"})
            append(root, "dynamic", "frida-vector", correlation, data={"plaintext": "demo"})
            append(
                root,
                "verification",
                "exact-match",
                correlation,
                data={"expected": "abc123", "actual": "def456"},
            )
            mismatch = run_bus("validate", "--root", root, expected_code=1)
            self.assertFalse(mismatch["complete"])
            self.assertEqual(
                mismatch["incomplete_correlations"][correlation],
                ["passing-verification"],
            )
            append(
                root,
                "verification",
                "empty-match",
                correlation,
                data={"expected": "", "actual": ""},
            )
            empty_match = run_bus("validate", "--root", root, expected_code=1)
            self.assertFalse(empty_match["complete"])
            self.assertEqual(empty_match["verified_correlation_ids"], [])

        with tempfile.TemporaryDirectory() as td:
            root = os.path.join(td, "evidence-artifact-mismatch")
            run_bus("init", "--root", root, "--case-id", "case-artifact-mismatch")
            correlation = "journey-no-artifact"
            append(
                root,
                "artifact",
                "foreign-apk-baseline",
                "journey-foreign-artifact",
                data={"package": "com.example.other"},
            )
            append(root, "screen", "screenshot", correlation, data={"screen": "account-page"})
            append(root, "traffic", "http-window", correlation, data={"path": "/api/account"})
            append(root, "static", "jadx-call-site", correlation, data={"method": "sign"})
            append(root, "dynamic", "frida-vector", correlation, data={"plaintext": "demo"})
            append(
                root,
                "verification",
                "exact-match",
                correlation,
                data={"expected": "abc123", "actual": "abc123"},
            )
            artifact_mismatch = run_bus("validate", "--root", root, expected_code=1)
            self.assertFalse(artifact_mismatch["complete"])
            self.assertNotIn("artifact", artifact_mismatch["missing_stages"])
            self.assertEqual(
                artifact_mismatch["incomplete_correlations"][correlation],
                ["artifact"],
            )

        with tempfile.TemporaryDirectory() as td:
            root = os.path.join(td, "evidence-bad-json")
            run_bus("init", "--root", root, "--case-id", "case-bad-json")
            with open(os.path.join(root, "events.jsonl"), "w", encoding="utf-8") as handle:
                handle.write("{not-valid-json\n")
            bad_json = run_bus("validate", "--root", root, expected_code=2)
            self.assertEqual(bad_json["error_code"], "bad_event_json")

    def test_15_v22_audit_hardening_regressions(self):
        # 1. plugin.json suggestedPrompts must stay <= 3 so Antigravity UI does not drop items
        root_manifest = json.loads(read_text(os.path.join(REPO_ROOT, "plugin.json")))
        self.assertLessEqual(len(root_manifest.get("suggestedPrompts", [])), 3)

        # 2. install.py strict `>` version range, Apple UDID detection, and iOS --auto-device isolation
        module_path = os.path.join(REPO_ROOT, "install.py")
        spec = importlib.util.spec_from_file_location("installer_v22_regressions", module_path)
        installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(installer)

        gt_range = installer.parse_version_range(">3.8.0")
        self.assertFalse(installer.check_version_constraint((3, 8, 0), gt_range))
        self.assertTrue(installer.check_version_constraint((3, 8, 1), gt_range))
        self.assertEqual(installer.format_version_constraint(gt_range), ">3.8.0")

        renamed_ios = {"id": "00008120-001A2B3C4D5E6F70", "type": "usb", "name": "沐阳测试机"}
        self.assertEqual(installer._classify_frida_device(renamed_ios, set()), "ios")

        with mock.patch.object(installer, "detect_connected_adb_devices", return_value=["emulator-5554"]):
            with mock.patch.object(installer, "detect_connected_ios_frida_devices", return_value=[]):
                ios_cfg = json.loads(installer.render_mcp_config(profile="ios-auto-re", client="claude", auto_device=True))
                self.assertNotIn("env", ios_cfg["mcpServers"]["frida"])

            with mock.patch.object(
                installer,
                "detect_connected_ios_frida_devices",
                return_value=["00008120-001A2B3C4D5E6F70"],
            ):
                ios_cfg_usb = json.loads(
                    installer.render_mcp_config(profile="ios-auto-re", client="claude", auto_device=True)
                )
                self.assertEqual(
                    ios_cfg_usb["mcpServers"]["frida"]["env"]["FRIDA_DEVICE_ID"],
                    "00008120-001A2B3C4D5E6F70",
                )

        # 3. evidence_bus rejects deleted target.apk, hollow empty stages, and relative path traversal
        bus = os.path.join(
            REPO_ROOT,
            "skills",
            "mobile-auto-re-orchestrator",
            "scripts",
            "evidence_bus.py",
        )
        with tempfile.TemporaryDirectory() as td:
            apk = os.path.join(td, "real.apk")
            with open(apk, "wb") as f:
                f.write(b"PK\x03\x04apk-bytes")
            case_dir = os.path.join(td, "case-hardened")
            subprocess.check_call([sys.executable, bus, "init", "--root", case_dir, "--target", apk], stdout=subprocess.DEVNULL)
            os.remove(apk)
            for st in ("artifact", "screen", "traffic", "static", "dynamic"):
                subprocess.check_call(
                    [sys.executable, bus, "append", "--root", case_dir, "--stage", st, "--correlation-id", "c1"],
                    stdout=subprocess.DEVNULL,
                )
            subprocess.check_call(
                [
                    sys.executable,
                    bus,
                    "append",
                    "--root",
                    case_dir,
                    "--stage",
                    "verification",
                    "--correlation-id",
                    "c1",
                    "--data",
                    "expected=ok",
                    "--data",
                    "actual=ok",
                ],
                stdout=subprocess.DEVNULL,
            )
            res = subprocess.run([sys.executable, bus, "validate", "--root", case_dir], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(res.returncode, 1)
            payload = json.loads(res.stdout)
            self.assertFalse(payload["complete"])
            codes = {e["code"] for e in payload["errors"]}
            self.assertIn("missing_target_file", codes)
            self.assertIn("empty_evidence_event", codes)

            # Path traversal check inside events.jsonl
            case_esc = os.path.join(td, "case-escape")
            subprocess.check_call([sys.executable, bus, "init", "--root", case_esc], stdout=subprocess.DEVNULL)
            outside = os.path.join(td, "secret.txt")
            with open(outside, "wb") as f:
                f.write(b"outside")
            ev = {
                "event_id": "evt-000001",
                "recorded_at": "2026-12-01T00:00:00.000Z",
                "stage": "screen",
                "kind": "screenshot",
                "correlation_id": "c1",
                "summary": "escape attempt",
                "data": {"note": "x"},
                "file": {"name": "secret.txt", "path": "../secret.txt", "sha256": "0" * 64, "size": 7, "ingested": True},
            }
            with open(os.path.join(case_esc, "events.jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps(ev) + "\n")
            res_esc = subprocess.run([sys.executable, bus, "validate", "--root", case_esc], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(res_esc.returncode, 1)
            self.assertIn("path_escape", {e["code"] for e in json.loads(res_esc.stdout)["errors"]})

    def test_09_docs_links_anchors_snapshot_and_zero_promo(self):
        forbidden = [
            "muyangcoursedescription",
            "讲师简介",
            "体系课程",
            "一次付费",
            "全网唯一品牌",
            "Muyang RE & AI",
            "2999",
            "5398",
            "750+",
        ]
        for md_name in ["README.md", "README_EN.md", "CONTRIBUTING.md", "CHANGELOG.md", "SECURITY.md", "llms.txt"]:
            p = os.path.join(REPO_ROOT, md_name)
            txt = read_text(p)
            for bad in forbidden:
                self.assertNotIn(bad, txt, f"Forbidden string '{bad}' in {md_name}")
            for rel in re.findall(r"\]\((\./[^)#]+)\)", txt):
                target_path = os.path.normpath(os.path.join(REPO_ROOT, rel))
                self.assertTrue(os.path.exists(target_path), f"Broken relative path {rel} in {md_name}")
            headings = {gfm_slug(m) for m in re.findall(r"(?m)^#{1,6}\s+(.+)$", txt)}
            for anchor in re.findall(r"\]\(#([^)]+)\)", txt):
                self.assertIn(anchor, headings, f"Broken TOC anchor #{anchor} in {md_name}")

        # Verify external link snapshot covers 100% of external GitHub links in docs
        auditor = os.path.join(REPO_ROOT, "scripts", "check_links.py")
        chk = subprocess.run([sys.executable, auditor, "--verify-snapshot"], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(chk.returncode, 0, chk.stderr)

    def test_16_ios_polish_and_triage_regressions(self):
        # 1. http_packet_differ: case-insensitive headers, Cookie split, nested JSON, Base64 padding guard
        http_cli = os.path.join(REPO_ROOT, "skills", "protocol-sign-reconstruct", "scripts", "http_packet_differ.py")
        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "r1.http")
            p2 = os.path.join(td, "r2.http")
            with open(p1, "w", encoding="utf-8") as f:
                f.write(
                    "POST /api/v1/order HTTP/1.1\n"
                    "X-Sign: aaaa1111bbbb2222cccc3333dddd4444\n"
                    "Cookie: sid=fixed123; nonce=11111111-1111-4111-8111-111111111111\n"
                    "Content-Type: application/json\n\n"
                    '{"meta":{"ts":1765500001},"page":1}'
                )
            with open(p2, "w", encoding="utf-8") as f:
                f.write(
                    "POST /api/v1/order HTTP/2\n"
                    "x-sign: 11112222333344445555666677778888\n"
                    "cookie: sid=fixed123; nonce=22222222-2222-4222-8222-222222222222\n"
                    "content-type: application/json\n\n"
                    '{"meta":{"ts":1765500009},"page":2}'
                )
            diff_res = json.loads(subprocess.check_output([sys.executable, http_cli, p1, p2, "--json"], text=True, encoding="utf-8"))
            self.assertIn("header:x-sign", diff_res["dynamic_fields"])
            self.assertEqual(diff_res["dynamic_fields"]["header:x-sign"]["classification"], "hex_128bit (MD5 / HMAC-MD5 / AES-block)")
            self.assertIn("cookie:nonce", diff_res["dynamic_fields"])
            self.assertEqual(diff_res["constant_fields"].get("cookie:sid"), "fixed123")
            self.assertIn("json:meta.ts", diff_res["dynamic_fields"])

            # Base64 body ending in '==' must NOT be misclassified as form-urlencoded
            b1 = os.path.join(td, "b1.http")
            b2 = os.path.join(td, "b2.http")
            with open(b1, "w", encoding="utf-8") as f:
                f.write("POST /enc HTTP/1.1\n\nU2FsdGVkX19hYmNkZWZnaGlqa2xtbm9wcQ==")
            with open(b2, "w", encoding="utf-8") as f:
                f.write("POST /enc HTTP/1.1\n\nU2FsdGVkX18xMjM0NTY3ODkwMTIzNDU2Nzg==")
            b_res = json.loads(subprocess.check_output([sys.executable, http_cli, b1, b2, "--json"], text=True, encoding="utf-8"))
            self.assertIn("body:raw", b_res["dynamic_fields"])
            self.assertNotIn("form:U2FsdGVkX19hYmNkZWZnaGlqa2xtbm9wcQ", b_res["dynamic_fields"])

        # 2. apk_packer_detector: SQLite assets/data.db must NOT false-positive as NetEase Yidun
        apk_cli = os.path.join(REPO_ROOT, "skills", "android-dex-unpacking", "scripts", "apk_packer_detector.py")
        with tempfile.TemporaryDirectory() as td:
            clean_apk = os.path.join(td, "sqlite_app.apk")
            with zipfile.ZipFile(clean_apk, "w") as zf:
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 200)
                zf.writestr("assets/data.db", b"SQLite format 3\x00" + b"\x00" * 64)
            apk_rep = json.loads(subprocess.check_output([sys.executable, apk_cli, clean_apk, "--json"], text=True, encoding="utf-8"))
            self.assertEqual(apk_rep["detected_packers"], {})

        # 3. elf_so_triage: stripped-section ELF64 recovers DT_SYMTAB + DT_HASH JNI exports, vaddr, and svc #0 count
        elf_cli = os.path.join(REPO_ROOT, "skills", "so-jni-triage", "scripts", "elf_so_triage.py")
        with tempfile.TemporaryDirectory() as td:
            strtab = b"\x00JNI_OnLoad\x00Java_com_demo_Sign_hash\x00"
            symtab = (
                b"\x00" * 24
                + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x401000, 32)
                + struct.pack("<IBBHQQ", 12, 0x12, 0, 1, 0x401100, 64)
            )
            hashtab = struct.pack("<II", 1, 3) + struct.pack("<IIII", 0, 0, 0, 0)
            dyn64 = (
                struct.pack("<qQ", 5, 0x200)  # DT_STRTAB
                + struct.pack("<qQ", 6, 0x240)  # DT_SYMTAB
                + struct.pack("<qQ", 4, 0x2a0)  # DT_HASH
                + struct.pack("<qQ", 11, 24)    # DT_SYMENT
                + struct.pack("<qQ", 0, 0)
            )
            buf = bytearray(0x400)
            buf[0:64] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
            buf[64:120] = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, len(buf), len(buf), 0x1000)
            buf[120:176] = struct.pack("<IIQQQQQQ", 2, 6, 0x180, 0x180, 0x180, len(dyn64), len(dyn64), 8)
            buf[0x180 : 0x180 + len(dyn64)] = dyn64
            buf[0x200 : 0x200 + len(strtab)] = strtab
            buf[0x240 : 0x240 + len(symtab)] = symtab
            buf[0x2A0 : 0x2A0 + len(hashtab)] = hashtab
            buf[0x300:0x304] = b"\x01\x00\x00\xd4"  # ARM64 inline svc #0
            buf[0x320:0x330] = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
            stripped_so = os.path.join(td, "stripped.so")
            with open(stripped_so, "wb") as f:
                f.write(buf)
            so_rep = json.loads(subprocess.check_output([sys.executable, elf_cli, stripped_so, "--json"], text=True, encoding="utf-8"))
            self.assertTrue(so_rep["has_jni_onload"])
            self.assertEqual({e["name"] for e in so_rep["jni_exports"]}, {"JNI_OnLoad", "Java_com_demo_Sign_hash"})
            self.assertEqual(so_rep["inline_svc0_count"], 1)
            self.assertEqual(so_rep["crypto_constant_details"]["AES Forward S-Box"]["vaddr"], "0x320")

        # 4. macho_ipa_triage capture_hints + app_extensions
        ios_cli = os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "macho_ipa_triage.py")
        with tempfile.TemporaryDirectory() as td:
            ipa_p = os.path.join(td, "Hints.ipa")
            plist_b = plistlib.dumps(
                {
                    "CFBundleIdentifier": "com.demo.hints",
                    "CFBundleExecutable": "HintsApp",
                    "CFBundleShortVersionString": "1.0",
                    "MinimumOSVersion": "15.0",
                    "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoapp"]}],
                    "NSAppTransportSecurity": {"NSExceptionDomains": {"api.demo.local": {"NSIncludesSubdomains": True}}},
                },
                fmt=plistlib.FMT_BINARY,
            )
            mh = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0x200000, 0) + struct.pack("<IIIII", 0x2C, 24, 0, 0, 0) + b"\x00" * 4
            with zipfile.ZipFile(ipa_p, "w") as zf:
                zf.writestr("Payload/Hints.app/Info.plist", plist_b)
                zf.writestr("Payload/Hints.app/HintsApp", mh)
                zf.writestr("Payload/Hints.app/PlugIns/Widget.appex/Info.plist", b"")
            ipa_rep = json.loads(subprocess.check_output([sys.executable, ios_cli, ipa_p, "--json"], text=True, encoding="utf-8"))
            self.assertEqual(ipa_rep["capture_hints"]["ats_exception_domains"], ["api.demo.local"])
            self.assertEqual(ipa_rep["capture_hints"]["url_schemes"], ["demoapp"])
            self.assertEqual(ipa_rep["capture_hints"]["app_extensions"], ["Widget.appex"])

        # 5. engine_artifact_triage.py
        eng_cli = os.path.join(REPO_ROOT, "skills", "il2cpp-hermes-miniapp", "scripts", "engine_artifact_triage.py")
        with tempfile.TemporaryDirectory() as td:
            hbc_p = os.path.join(td, "main.jsbundle")
            with open(hbc_p, "wb") as f:
                f.write(b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + struct.pack("<I", 94) + b"\x00" * 32)
            hbc_rep = json.loads(subprocess.check_output([sys.executable, eng_cli, hbc_p, "--json"], text=True, encoding="utf-8"))
            self.assertEqual(hbc_rep["artifact_type"], "hermes_bytecode")
            self.assertEqual(hbc_rep["hbc_version"], 94)

            meta_p = os.path.join(td, "global-metadata.dat")
            with open(meta_p, "wb") as f:
                f.write(b"\xaf\x1b\xb1\xfa" + struct.pack("<IIIII", 29, 24, 16, 40, 8) + b"\x00" * 40)
            meta_rep = json.loads(subprocess.check_output([sys.executable, eng_cli, meta_p, "--json"], text=True, encoding="utf-8"))
            self.assertTrue(meta_rep["standard_magic"])
            self.assertEqual(meta_rep["metadata_version"], 29)
            self.assertFalse(meta_rep["likely_encrypted"])

        # 6. install.py presence-only tool check (`xcrun version 72.`) & evidence_bus report
        spec = importlib.util.spec_from_file_location("installer_v23_check", os.path.join(REPO_ROOT, "install.py"))
        inst = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inst)
        with mock.patch.object(inst.shutil, "which", return_value="/usr/bin/xcrun"):
            with mock.patch.object(inst.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="xcrun version 72.\n", stderr="")):
                res = inst.probe_tool(["xcrun"], ["--version"], version_constraint=inst.combine_version_constraints([]))
        self.assertTrue(res["ok"])

        bus = os.path.join(REPO_ROOT, "skills", "mobile-auto-re-orchestrator", "scripts", "evidence_bus.py")
        with tempfile.TemporaryDirectory() as td:
            cdir = os.path.join(td, "case-rpt")
            subprocess.check_call([sys.executable, bus, "init", "--root", cdir, "--case-id", "c-rpt"], stdout=subprocess.DEVNULL)
            bad_ws = subprocess.run([sys.executable, bus, "append", "--root", cdir, "--stage", "screen", "--correlation-id", "   ", "--data", "k=v"], capture_output=True, text=True)
            self.assertEqual(bad_ws.returncode, 2)
            rpt = subprocess.run([sys.executable, bus, "report", "--root", cdir, "--format", "markdown"], capture_output=True, text=True)
            self.assertEqual(rpt.returncode, 1)
            self.assertIn("(INCOMPLETE)", rpt.stdout)

    def test_17_ios_re_mcp_server_roothide_and_workflow(self):
        server_path = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy", "server.py")
        drivers_path = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy", "drivers.py")
        addon_path = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy", "mitm_capture_addon.py")

        # 1. Real MCP JSON-RPC 2.0 stdio handshake + tools/list + tools/call
        reqs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "ios_aslr_convert",
                    "arguments": {
                        "module_base": "0x104a1c000",
                        "static_addr": "0x1000284ac",
                        "is_framework": False,
                        "module_name": "TargetApp",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "ios_aslr_convert",
                    "arguments": {
                        "module_base": "0x108000000",
                        "runtime_addr": "0x108001234",
                        "is_framework": True,
                        "module_name": "App",
                    },
                },
            },
        ]
        stdin_blob = "\n".join(json.dumps(r) for r in reqs) + "\n"
        proc = subprocess.run(
            [sys.executable, server_path],
            input=stdin_blob,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resps = {r["id"]: r for r in (json.loads(line) for line in proc.stdout.splitlines() if line.strip())}
        self.assertEqual(resps[1]["result"]["serverInfo"]["name"], "ios-re-mcp")
        tool_names = {t["name"] for t in resps[2]["result"]["tools"]}
        self.assertEqual(len(tool_names), 11)
        for expected_tool in ("ios_device_preflight", "ios_prepare_ipa", "ios_screen_inspect", "ios_ui_act", "ios_act_and_capture", "ios_runtime_probe"):
            self.assertIn(expected_tool, tool_names)

        aslr_main = json.loads(resps[3]["result"]["content"][0]["text"])
        self.assertEqual(aslr_main["runtime_addr"], "0x104a444ac")
        self.assertEqual(aslr_main["lldb_breakpoint_cmd"], "br s -a 0x104a444ac")
        aslr_fw = json.loads(resps[4]["result"]["content"][0]["text"])
        self.assertEqual(aslr_fw["ida_addr"], "0x1234")

        # 2. In-process test of ios_act_and_capture auto-diff + Target Field Confirmation Gate & Human Checkpoint
        srv_mod = importlib.util.spec_from_file_location("ios_re_mcp_srv_test", server_path)
        server_module = importlib.util.module_from_spec(srv_mod)
        srv_mod.loader.exec_module(server_module)
        srv = server_module.IosReMcpServer()

        with tempfile.TemporaryDirectory() as td:
            cdir = os.path.join(td, "cap")
            fdir = os.path.join(cdir, "flows")
            os.makedirs(fdir, exist_ok=True)
            f1 = os.path.join(fdir, "flow-000001.http")
            f2 = os.path.join(fdir, "flow-000002.http")
            with open(f1, "w", encoding="utf-8") as h:
                h.write("POST /api/v1/login HTTP/1.1\nHost: api.demo.local\nX-Sign: aaaa1111bbbb2222cccc3333dddd4444\n\n{\"ts\":1765500001}")
            with open(f2, "w", encoding="utf-8") as h:
                h.write("POST /api/v1/login HTTP/1.1\nHost: api.demo.local\nX-Sign: 99998888777766665555444433332222\n\n{\"ts\":1765500005}")

            now = 2000000000.0
            with open(os.path.join(cdir, "flows.jsonl"), "w", encoding="utf-8") as jf:
                for fid, path, ep in (("flow-000001", f1, now - 10), ("flow-000002", f2, now + 1)):
                    jf.write(json.dumps({
                        "flow_id": fid,
                        "epoch": ep,
                        "method": "POST",
                        "host": "api.demo.local",
                        "path": "/api/v1/login",
                        "status_code": 200,
                        "raw_http_path": path,
                    }) + "\n")

            with mock.patch.object(server_module.time, "time", return_value=now):
                with mock.patch.object(srv.frida_ui, "tap_element", return_value={"ok": True, "method": "UIControl.sendActionsForControlEvents"}):
                    out_ask, is_err = srv.dispatch_tool(
                        "ios_act_and_capture",
                        {"action": "tap", "text": "Query", "capture_dir": cdir, "settle_seconds": 0},
                    )
            self.assertFalse(is_err)
            self.assertTrue(out_ask["ok"])
            self.assertTrue(out_ask["needs_target_field_confirmation"])
            self.assertIn("header:x-sign", out_ask["endpoint_diffs"][0]["dynamic_candidates"])

            with mock.patch.object(server_module.time, "time", return_value=now):
                with mock.patch.object(srv.frida_ui, "tap_element", return_value={"ok": True, "method": "UIControl.sendActionsForControlEvents"}):
                    out_locked, _ = srv.dispatch_tool(
                        "ios_act_and_capture",
                        {"action": "tap", "text": "Query", "capture_dir": cdir, "settle_seconds": 0, "target_fields": ["x-sign"]},
                    )
            self.assertFalse(out_locked["needs_target_field_confirmation"])
            self.assertEqual(len(out_locked["target_fields_locked"]), 1)

            # Sensitive button without human_confirmed must stop at Human Checkpoint
            with mock.patch.object(srv.frida_ui, "tap_element", return_value={"ok": False, "requiresHumanCheckpoint": True, "reason": "Sensitive password button"}):
                chk, is_err_chk = srv.dispatch_tool("ios_ui_act", {"action": "tap", "text": "支付", "driver": "frida"})
            self.assertFalse(is_err_chk)
            self.assertTrue(chk["requiresHumanCheckpoint"])

        # 3. Drivers: iPhone 13 Pro (iPhone14,2 arm64e) discovery & mitm_capture_addon host filter
        drv_spec = importlib.util.spec_from_file_location("ios_re_mcp_drv_test", drivers_path)
        drv_mod = importlib.util.module_from_spec(drv_spec)
        drv_spec.loader.exec_module(drv_mod)

        def fake_which(cmd):
            return f"/usr/local/bin/{cmd}" if cmd in ("idevice_id", "ideviceinfo", "frida-ls-devices") else None

        def fake_run(cmd, **kwargs):
            if cmd[0].endswith("idevice_id"):
                return {"ok": True, "returncode": 0, "stdout": "00008110-0011223344556677\n", "stderr": ""}
            if cmd[0].endswith("ideviceinfo"):
                return {
                    "ok": True,
                    "returncode": 0,
                    "stdout": "DeviceName: iPhone 13 Pro\nProductType: iPhone14,2\nProductVersion: 16.5\nCPUArchitecture: arm64e\n",
                    "stderr": "",
                }
            if cmd[0].endswith("frida-ls-devices"):
                return {
                    "ok": True,
                    "returncode": 0,
                    "stdout": "Id Type Name\n---\n00008110-0011223344556677 usb iPhone 13 Pro\n",
                    "stderr": "",
                }
            return {"ok": False, "returncode": 1, "stdout": "", "stderr": ""}

        with mock.patch.object(drv_mod.shutil, "which", side_effect=fake_which):
            with mock.patch.object(drv_mod, "_run_cmd", side_effect=fake_run):
                inv = drv_mod.discover_ios_devices(probe_drivers=False)
        self.assertEqual(inv["device_count"], 1)
        self.assertEqual(inv["devices"][0]["model_name"], "iPhone 13 Pro")
        self.assertEqual(inv["devices"][0]["cpu_arch"], "arm64e")
        self.assertTrue(inv["devices"][0]["frida_visible"])

        addon_spec = importlib.util.spec_from_file_location("mitm_addon_test", addon_path)
        addon_mod = importlib.util.module_from_spec(addon_spec)
        addon_spec.loader.exec_module(addon_mod)
        self.assertTrue(addon_mod._host_matches("gateway.apple.com", addon_mod.DEFAULT_EXCLUDES))
        self.assertFalse(addon_mod._host_matches("api.target.local", addon_mod.DEFAULT_EXCLUDES))

    def test_18_ios_re_agent_driver_and_tweak_artifacts(self):
        import http.server
        import shutil
        import threading

        # 1. Verify ultra-thin SpringBoard tweak sources and safety invariants
        agent_dir = os.path.join(REPO_ROOT, "ios_agent")
        required_files = [
            "Makefile",
            "control",
            "IosReAgent.plist",
            "Tweak.x",
            "IosReTouchEngine.h",
            "IosReTouchEngine.m",
            "IosReVideoStreamer.h",
            "IosReVideoStreamer.m",
            "IosReHttpServer.h",
            "IosReHttpServer.m",
            "build_all.sh",
            "README.md",
        ]
        for fname in required_files:
            fpath = os.path.join(agent_dir, fname)
            self.assertTrue(os.path.isfile(fpath), f"Missing ios_agent source file: {fname}")

        with open(os.path.join(agent_dir, "IosReAgent.plist"), "r", encoding="utf-8") as f:
            plist_txt = f.read()
        self.assertIn("com.apple.springboard", plist_txt)
        self.assertNotIn("com.apple.UIKit", plist_txt)

        with open(os.path.join(agent_dir, "IosReTouchEngine.m"), "r", encoding="utf-8") as f:
            touch_m = f.read()
        self.assertIn("atNormalizedPoint:", touch_m)
        self.assertIn("cx / sw", touch_m)
        self.assertIn("keyRepresentationWithType:", touch_m)
        self.assertIn("generalPasteboard", touch_m)
        self.assertNotIn("8098", touch_m)

        with open(os.path.join(agent_dir, "IosReVideoStreamer.m"), "r", encoding="utf-8") as f:
            video_m = f.read()
        self.assertIn("CARenderServerRenderDisplay", video_m)
        self.assertIn("VTCompressionSessionCreate", video_m)
        self.assertIn("VTPixelTransferSessionTransferImage", video_m)
        self.assertIn("TCP_NODELAY", video_m)
        self.assertIn("kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange", video_m)

        with open(os.path.join(agent_dir, "IosReHttpServer.m"), "r", encoding="utf-8") as f:
            http_m = f.read()
        self.assertIn("INADDR_LOOPBACK", http_m)
        self.assertIn("SO_NOSIGPIPE", http_m)
        self.assertIn("TCP_NODELAY", http_m)
        self.assertIn("constantTimeEquals", http_m)
        self.assertIn("isPrivateIPv4HostOrder", http_m)
        self.assertIn("/wifi", http_m)
        self.assertIn("/clipboard", http_m)
        self.assertIn("/wake", http_m)
        self.assertIn("/stream/touch", http_m)
        self.assertIn("/touch", http_m)
        self.assertIn("NSNetService", http_m)
        self.assertIn("_iosreagent._tcp.", http_m)
        self.assertIn("/stream/h264", http_m)
        self.assertIn("/stream/mjpeg", http_m)
        self.assertIn("/key", http_m)
        self.assertIn("/type", http_m)
        self.assertNotIn("INADDR_ANY", http_m)

        # If prebuilt .debs and dpkg-deb exist locally, verify all 3 jailbreak architectures
        dist_dir = os.path.join(agent_dir, "dist")
        expected_debs = {
            "roothide-mu_ios_agent_1.3.0_iphoneos-arm64e.deb": "Architecture: iphoneos-arm64e",
            "rootless-mu_ios_agent_1.3.0_iphoneos-arm64.deb": "Architecture: iphoneos-arm64",
            "rootful-mu_ios_agent_1.3.0_iphoneos-arm.deb": "Architecture: iphoneos-arm",
        }
        dpkg_deb = shutil.which("dpkg-deb")
        if dpkg_deb and os.path.isdir(dist_dir):
            for deb_name, arch_line in expected_debs.items():
                deb_path = os.path.join(dist_dir, deb_name)
                self.assertTrue(os.path.isfile(deb_path), f"Missing v1.3.0 deb: {deb_path}")
                info_out = subprocess.check_output([dpkg_deb, "-I", deb_path], text=True, encoding="utf-8")
                self.assertIn(arch_line, info_out)
                self.assertIn("Version: 1.3.0", info_out)
                contents_out = subprocess.check_output([dpkg_deb, "-c", deb_path], text=True, encoding="utf-8")
                self.assertIn("IosReAgent.dylib", contents_out)
                self.assertIn("IosReAgent.plist", contents_out)
                self.assertNotIn("IosReTouchDaemon", contents_out)

        # 2. Spin up a local HTTP server mimicking ios-re-agent (:8099) and verify end-to-end driver & MCP routing
        recorded = []
        fake_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24

        class MockIosReAgentHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _reply_json(self, obj, code=200):
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                recorded.append(("GET", self.path, None))
                if self.path == "/health":
                    self._reply_json({
                        "ok": True,
                        "agent": "ios-re-agent",
                        "version": "1.0.0",
                        "jb_scheme": "roothide",
                        "arch": "arm64e",
                        "hid_ready": True,
                        "screenshot_ready": True,
                        "frontmost_bundle_id": "com.demo.target",
                    })
                elif self.path == "/frontmost":
                    self._reply_json({
                        "ok": True,
                        "frontmost_bundle_id": "com.demo.target",
                        "display_name": "DemoTarget",
                        "pid": 4321,
                        "screen_locked": False,
                        "screen": {"width": 390, "height": 844, "scale": 3.0},
                    })
                elif self.path.startswith("/screenshot"):
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Content-Length", str(len(fake_png)))
                    self.end_headers()
                    self.wfile.write(fake_png)
                elif self.path == "/clipboard":
                    self._reply_json({"ok": True, "text": "phone-clip-xyz"})
                else:
                    self._reply_json({"ok": False, "error": "not found"}, code=404)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                data = json.loads(raw.decode("utf-8"))
                recorded.append(("POST", self.path, data))
                if self.path == "/tap":
                    self._reply_json({"ok": True, "driver": "ios-re-agent", "x": data["x"], "y": data["y"]})
                elif self.path == "/swipe":
                    self._reply_json({"ok": True, "driver": "ios-re-agent", "steps": data.get("steps", 12)})
                elif self.path == "/press":
                    self._reply_json({"ok": True, "driver": "ios-re-agent", "key": data["key"]})
                elif self.path == "/launch":
                    self._reply_json({"ok": True, "driver": "ios-re-agent", "bundle_id": data["bundle_id"]})
                elif self.path == "/terminate":
                    self._reply_json({"ok": True, "driver": "ios-re-agent", "bundle_id": data["bundle_id"]})
                elif self.path == "/key":
                    self._reply_json({"ok": True, "driver": "ios-re-agent", "key": data.get("key", "")})
                elif self.path == "/type":
                    self._reply_json({"ok": True, "driver": "ios-re-agent", "method": data.get("method", "auto"), "length": len(data.get("text", ""))})
                elif self.path == "/clipboard":
                    self._reply_json({"ok": True, "driver": "ios-re-agent", "length": len(data.get("text", ""))})
                elif self.path == "/wake":
                    self._reply_json({"ok": True, "driver": "ios-re-agent"})
                else:
                    self._reply_json({"ok": False, "error": "unknown"}, code=404)

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockIosReAgentHandler)
        mock_port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            server_path = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy", "server.py")
            srv_spec = importlib.util.spec_from_file_location("ios_re_mcp_srv_agent_test", server_path)
            srv_mod = importlib.util.module_from_spec(srv_spec)
            srv_spec.loader.exec_module(srv_mod)
            srv = srv_mod.IosReMcpServer()

            class StubIproxy:
                def resolve_endpoint(self, remote_port, udid=None):
                    if int(remote_port) == 8099:
                        return "127.0.0.1", mock_port, None
                    return None, None, "not running"

            srv.iproxy = StubIproxy()
            srv.ios_agent.iproxy = srv.iproxy

            # Preflight driver discovery must detect ios_re_agent first and populate jb_scheme=roothide
            def fake_which(cmd):
                return f"/usr/local/bin/{cmd}" if cmd in ("idevice_id", "frida-ls-devices") else None

            def fake_run(cmd, **kwargs):
                if cmd[0].endswith("idevice_id"):
                    return {"ok": True, "returncode": 0, "stdout": "00008110-0011223344556677\n", "stderr": ""}
                if cmd[0].endswith("frida-ls-devices"):
                    return {"ok": True, "returncode": 0, "stdout": "Id Type Name\n---\n00008110-0011223344556677 usb iPhone 13 Pro\n", "stderr": ""}
                return {"ok": False, "returncode": 1, "stdout": "", "stderr": ""}

            with mock.patch.object(srv_mod.drivers.shutil, "which", side_effect=fake_which):
                with mock.patch.object(srv_mod.drivers, "_run_cmd", side_effect=fake_run):
                    inv = srv_mod.drivers.discover_ios_devices(iproxy_mgr=srv.iproxy, probe_drivers=True)
            self.assertEqual(inv["devices"][0]["available_ui_drivers"][0], "ios_re_agent")
            self.assertEqual(inv["devices"][0]["jb_scheme"], "roothide")

            # ios_screen_inspect must pick up frontmost_bundle_id and screenshot via ios_re_agent
            with tempfile.TemporaryDirectory() as td:
                shot_out = os.path.join(td, "snap.png")
                with mock.patch.object(srv.frida_ui, "inspect_screen", return_value={"ok": True, "elementCount": 1, "elements": [{"index": 0, "text": "Go"}]}):
                    insp, is_err = srv.dispatch_tool("ios_screen_inspect", {"screenshot_path": shot_out})
                self.assertFalse(is_err)
                self.assertTrue(insp["ok"])
                self.assertEqual(insp["frontmost"]["frontmost_bundle_id"], "com.demo.target")
                self.assertEqual(insp["screenshot"]["method"], "ios_re_agent")
                self.assertTrue(os.path.isfile(shot_out))
                with open(shot_out, "rb") as sf:
                    self.assertEqual(sf.read(), fake_png)

            # ios_ui_act coordinate tap, swipe, press, launch_app, terminate_app all route to ios_re_agent
            tap_res, is_err = srv.dispatch_tool("ios_ui_act", {"action": "tap", "x": 195, "y": 420})
            self.assertFalse(is_err)
            self.assertTrue(tap_res["ok"])
            self.assertEqual(tap_res["driver"], "ios-re-agent")

            sw_res, is_err = srv.dispatch_tool("ios_ui_act", {"action": "swipe", "x": 195, "y": 650, "x2": 195, "y2": 200})
            self.assertFalse(is_err)
            self.assertTrue(sw_res["ok"])
            self.assertEqual(sw_res["driver"], "ios-re-agent")

            pr_res, is_err = srv.dispatch_tool("ios_ui_act", {"action": "press", "key": "home"})
            self.assertFalse(is_err)
            self.assertTrue(pr_res["ok"])
            self.assertEqual(pr_res["key"], "home")

            ln_res, is_err = srv.dispatch_tool("ios_ui_act", {"action": "launch_app", "target_app": "com.demo.target"})
            self.assertFalse(is_err)
            self.assertTrue(ln_res["ok"])
            self.assertEqual(ln_res["bundle_id"], "com.demo.target")

            tm_res, is_err = srv.dispatch_tool("ios_ui_act", {"action": "terminate_app", "target_app": "com.demo.target"})
            self.assertFalse(is_err)
            self.assertTrue(tm_res["ok"])
            self.assertEqual(tm_res["bundle_id"], "com.demo.target")

            ty_res, is_err = srv.dispatch_tool("ios_ui_act", {"action": "input_text", "driver": "ios_re_agent", "text": "网易新闻"})
            self.assertFalse(is_err)
            self.assertTrue(ty_res["ok"])
            self.assertEqual(ty_res["length"], 4)

            key_res = srv.ios_agent.send_key("enter", modifiers=["cmd"])
            self.assertTrue(key_res["ok"])

            cb_get = srv.ios_agent.get_clipboard()
            self.assertTrue(cb_get["ok"])
            self.assertEqual(cb_get["text"], "phone-clip-xyz")
            cb_set = srv.ios_agent.set_clipboard("mac-to-phone")
            self.assertTrue(cb_set["ok"])
            wk_res = srv.ios_agent.wake()
            self.assertTrue(wk_res["ok"])

            post_paths = [p for m, p, _ in recorded if m == "POST"]
            self.assertEqual(post_paths, ["/tap", "/swipe", "/press", "/launch", "/terminate", "/type", "/key", "/clipboard", "/wake"])
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_19_ios_scrcpy_and_live_viewer(self):
        import base64
        import hashlib
        import http.server
        import platform
        import plistlib
        import socket
        import struct
        import threading
        import urllib.error
        import urllib.request

        mcp_dir = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy")
        self.assertFalse(os.path.exists(os.path.join(mcp_dir, "ios_scrcpy")), "Legacy ios_scrcpy/ should be removed")
        for rel in (
            "live_viewer.py",
            "ios_scrcpy.py",
            os.path.join("ios_scrcpy_native", "CMakeLists.txt"),
            os.path.join("ios_scrcpy_native", "build.sh"),
            os.path.join("ios_scrcpy_native", "build.ps1"),
            os.path.join("ios_scrcpy_native", "README.md"),
            os.path.join("ios_scrcpy_native", "src", "main.c"),
            os.path.join("ios_scrcpy_native", "src", "net.h"),
            os.path.join("ios_scrcpy_native", "src", "net.c"),
            os.path.join("ios_scrcpy_native", "src", "video.h"),
            os.path.join("ios_scrcpy_native", "src", "video.c"),
            os.path.join("ios_scrcpy_native", "src", "video_mac.m"),
            os.path.join("ios_scrcpy_native", "src", "input_queue.h"),
            os.path.join("ios_scrcpy_native", "src", "input_queue.c"),
        ):
            self.assertTrue(os.path.isfile(os.path.join(mcp_dir, rel)), f"Missing mirror artifact: {rel}")

        # Mock ios-re-agent v1.2.0 with Wi-Fi X-Auth-Token enforcement, IRH2 H.264 stream, MJPEG stream, /key, /type, and JPEG->PNG fallback
        fake_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        fake_jpg = b"\xff\xd8\xff\xe0" + b"\x00" * 24 + b"\xff\xd9"
        fake_annexb = b"\x00\x00\x00\x01\x67\x42\xe0\x1f\x00\x00\x00\x01\x68\xce\x3c\x80\x00\x00\x00\x01\x65\x88\x84"
        expected_token = "a1b2c3d4e5f60718293a4b5c"
        stream_state = {"enable_h264": True, "require_token": True}
        recorded = []

        class MockAgentHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send_json(self, obj, code=200):
                b = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _check_auth(self):
                if not stream_state["require_token"]:
                    return True
                tok = self.headers.get("X-Auth-Token", "")
                if tok != expected_token:
                    self._send_json({"ok": False, "error": "Unauthorized"}, code=401)
                    return False
                return True

            def do_GET(self):
                recorded.append(("GET", self.path))
                if not self._check_auth():
                    return
                if self.path == "/health":
                    self._send_json({
                        "ok": True,
                        "agent": "ios-re-agent",
                        "version": "1.2.0" if stream_state["enable_h264"] else "1.0.3",
                        "jb_scheme": "roothide",
                        "arch": "arm64e",
                        "ios_version": "16.5",
                        "transport": "wifi",
                        "wifi_enabled": True,
                        "wifi_listening": True,
                        "wifi_ip": "192.168.1.100",
                        "wifi_port": 8099,
                        "ax_backboard_ready": True,
                        "keyboard_ready": stream_state["enable_h264"],
                        "h264_stream_ready": stream_state["enable_h264"],
                        "screen": {"width": 390, "height": 844, "scale": 3.0},
                    })
                elif self.path == "/frontmost":
                    self._send_json({"ok": True, "frontmost_bundle_id": "com.demo.app", "pid": 999})
                elif self.path.startswith("/stream/h264"):
                    if not stream_state["enable_h264"]:
                        self._send_json({"ok": False, "error": "Unknown route"}, code=404)
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("X-Capture-Backend", "render_server")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    shdr = b"IRH2" + struct.pack("!HHHH", 540, 1170, 60, 1)
                    pkt = bytes([1]) + struct.pack("!QI", 123456, len(fake_annexb)) + fake_annexb
                    self.wfile.write(shdr + pkt)
                    self.wfile.flush()
                elif self.path.startswith("/stream/mjpeg"):
                    self.send_response(200)
                    self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    part = (
                        f"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: {len(fake_jpg)}\r\n\r\n".encode("ascii")
                        + fake_jpg
                        + b"\r\n"
                    )
                    self.wfile.write(part)
                    self.wfile.flush()
                elif "format=jpeg" in self.path:
                    self._send_json({"ok": False, "error": "Failed to encode screenshot image"}, code=500)
                elif self.path.startswith("/screenshot"):
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Content-Length", str(len(fake_png)))
                    self.end_headers()
                    self.wfile.write(fake_png)
                else:
                    self._send_json({"ok": False, "error": "not found"}, code=404)

            def do_POST(self):
                if not self._check_auth():
                    return
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                recorded.append(("POST", self.path, body))
                if self.path == "/wifi":
                    self._send_json({
                        "ok": True,
                        "wifi_enabled": True,
                        "wifi_listening": True,
                        "wifi_ip": "192.168.1.100",
                        "wifi_port": 8099,
                        "connect_url": "http://192.168.1.100:8099",
                        "token": expected_token,
                    })
                else:
                    self._send_json({"ok": True, "echo": self.path, "body": body})

        def _ws_read_frame(sock):
            hdr = sock.recv(2)
            while len(hdr) < 2:
                ch = sock.recv(2 - len(hdr))
                if not ch:
                    raise EOFError("ws header eof")
                hdr += ch
            opcode = hdr[0] & 0x0F
            ln = hdr[1] & 0x7F
            if ln == 126:
                ext = sock.recv(2)
                ln = struct.unpack("!H", ext)[0]
            elif ln == 127:
                ext = sock.recv(8)
                ln = struct.unpack("!Q", ext)[0]
            payload = bytearray()
            while len(payload) < ln:
                ch = sock.recv(ln - len(payload))
                if not ch:
                    raise EOFError("ws payload eof")
                payload.extend(ch)
            return opcode, bytes(payload)

        def _ws_connect(port, path):
            sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            sock.settimeout(5.0)
            ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            sock.sendall(req)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                ch = sock.recv(1024)
                if not ch:
                    break
                buf.extend(ch)
            sep = buf.find(b"\r\n\r\n")
            resp_hdr = buf[:sep].decode("ascii", errors="replace")
            expected_acc = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            return sock, resp_hdr, expected_acc, bytes(buf[sep + 4:])

        agent_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockAgentHandler)
        agent_port = agent_srv.server_address[1]
        agent_url = f"http://127.0.0.1:{agent_port}"
        threading.Thread(target=agent_srv.serve_forever, daemon=True).start()

        viewer_srv = None
        try:
            # 1. Verify live_viewer.py HTML, /ws/h264 WebCodecs bridge, /api/mjpeg, /api/key, /api/type & fallback
            lv_spec = importlib.util.spec_from_file_location(
                "live_viewer_under_test", os.path.join(mcp_dir, "live_viewer.py")
            )
            lv_mod = importlib.util.module_from_spec(lv_spec)
            lv_spec.loader.exec_module(lv_mod)

            # Verify missing token gets rejected with 401 before setting valid Wi-Fi token
            bad_proxy = lv_mod.AgentProxy(agent_url=agent_url, auth_token="wrong-token")
            st_unauth, _, _ = bad_proxy.request("GET", "/health")
            self.assertEqual(st_unauth, 401)

            proxy = lv_mod.AgentProxy(agent_url=agent_url, auth_token=expected_token)
            viewer_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), lv_mod.make_handler(proxy, initial_fps=60, initial_width=540))
            vport = viewer_srv.server_address[1]
            threading.Thread(target=viewer_srv.serve_forever, daemon=True).start()

            with urllib.request.urlopen(f"http://127.0.0.1:{vport}/", timeout=5) as r:
                html = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertIn("iOS RE Scrcpy Web", html)
                self.assertIn("VideoDecoder", html)
                self.assertIn("compositionend", html)
                self.assertIn("requestAnimationFrame", html)
            with urllib.request.urlopen(f"http://127.0.0.1:{vport}/api/health", timeout=5) as r:
                h = json.loads(r.read().decode("utf-8"))
                self.assertTrue(h["ok"])
                self.assertEqual(h["version"], "1.2.0")
                self.assertEqual(h["transport"], "wifi")
                self.assertTrue(h["keyboard_ready"])
                self.assertTrue(h["h264_stream_ready"])
            with urllib.request.urlopen(f"http://127.0.0.1:{vport}/api/screenshot?format=jpeg", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(r.read(), fake_png)
            with urllib.request.urlopen(f"http://127.0.0.1:{vport}/api/mjpeg?fps=15", timeout=5) as r:
                self.assertEqual(r.status, 200)
                mjpeg_body = r.read()
                self.assertIn(fake_jpg, mjpeg_body)

            # RFC 6455 WebSocket /ws/h264 bridge verification (v1.1.0 IRH2 -> WS config JSON + binary Annex-B)
            ws_sock, ws_hdr, expected_acc, leftover = _ws_connect(vport, "/ws/h264?fps=60&width=540")
            try:
                self.assertIn("101 Switching Protocols", ws_hdr)
                self.assertIn(f"Sec-WebSocket-Accept: {expected_acc}", ws_hdr)
                # Read combined stream from leftover + socket
                raw_ws = bytearray(leftover)
                while len(raw_ws) < 200:
                    try:
                        chunk = ws_sock.recv(4096)
                        if not chunk:
                            break
                        raw_ws.extend(chunk)
                    except socket.timeout:
                        break
                # Parse two WebSocket frames from raw_ws
                frames = []
                pos = 0
                while pos + 2 <= len(raw_ws):
                    op = raw_ws[pos] & 0x0F
                    ln = raw_ws[pos + 1] & 0x7F
                    pos += 2
                    if ln == 126:
                        ln = struct.unpack("!H", raw_ws[pos:pos + 2])[0]
                        pos += 2
                    elif ln == 127:
                        ln = struct.unpack("!Q", raw_ws[pos:pos + 8])[0]
                        pos += 8
                    frames.append((op, bytes(raw_ws[pos:pos + ln])))
                    pos += ln
                self.assertGreaterEqual(len(frames), 2)
                self.assertEqual(frames[0][0], 0x01)
                cfg_msg = json.loads(frames[0][1].decode("utf-8"))
                self.assertEqual(cfg_msg["type"], "config")
                self.assertEqual(cfg_msg["width"], 540)
                self.assertEqual(cfg_msg["height"], 1170)
                self.assertEqual(cfg_msg["backend"], "render_server")
                self.assertEqual(frames[1][0], 0x02)
                self.assertEqual(frames[1][1][0], 1)
                self.assertEqual(struct.unpack("!Q", frames[1][1][1:9])[0], 123456)
                self.assertEqual(frames[1][1][9:], fake_annexb)
            finally:
                ws_sock.close()

            # Backward-compatibility check: v1.0.3 agent returns 404 on /stream/h264 -> WS sends fallback=poll JSON
            stream_state["enable_h264"] = False
            ws_sock2, ws_hdr2, _, leftover2 = _ws_connect(vport, "/ws/h264?fps=60&width=540")
            try:
                self.assertIn("101 Switching Protocols", ws_hdr2)
                raw2 = bytearray(leftover2)
                while True:
                    chunk = ws_sock2.recv(4096)
                    if not chunk:
                        break
                    raw2.extend(chunk)
                ln2 = raw2[1] & 0x7F
                off2 = 2
                if ln2 == 126:
                    ln2 = struct.unpack("!H", raw2[2:4])[0]
                    off2 = 4
                err_msg = json.loads(raw2[off2:off2 + ln2].decode("utf-8"))
                self.assertEqual(err_msg["type"], "error")
                self.assertEqual(err_msg["status"], 404)
                self.assertEqual(err_msg["fallback"], "poll")
            finally:
                ws_sock2.close()
            stream_state["enable_h264"] = True

            for path, payload in (
                ("/api/tap", {"x": 100, "y": 200}),
                ("/api/swipe", {"x1": 100, "y1": 500, "x2": 100, "y2": 200}),
                ("/api/press", {"key": "home"}),
                ("/api/key", {"key": "backspace"}),
                ("/api/key", {"key": "v", "modifiers": ["cmd"]}),
                ("/api/type", {"text": "你好 world", "method": "auto", "submit": True}),
                ("/api/launch", {"bundle_id": "com.demo.app"}),
                ("/api/terminate", {"bundle_id": "com.demo.app"}),
            ):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{vport}{path}",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    self.assertTrue(json.loads(r.read().decode("utf-8"))["ok"])

            for bad_path, bad_payload in (
                ("/api/tap", {"x": "NaN", "y": 1}),
                ("/api/press", {"key": "invalid_key"}),
                ("/api/key", {}),
                ("/api/type", {"text": 12345}),
            ):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{vport}{bad_path}",
                    data=json.dumps(bad_payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 400)

            # 2. Verify unified ios_scrcpy.py argument builder (H.264 stream + macOS unjailbroken --usb-watch)
            sc_spec = importlib.util.spec_from_file_location(
                "ios_scrcpy_under_test", os.path.join(mcp_dir, "ios_scrcpy.py")
            )
            sc_mod = importlib.util.module_from_spec(sc_spec)
            sc_spec.loader.exec_module(sc_mod)

            watch_args = sc_mod.build_native_args(
                usb_watch=True,
                device_name="iPhone13P",
                always_on_top=True,
                invert_scroll=True,
                max_height=760,
            )
            self.assertEqual(
                watch_args,
                [
                    "--max-height",
                    "760",
                    "--usb-watch",
                    "--device-name",
                    "iPhone13P",
                    "--always-on-top",
                    "--invert-scroll",
                ],
            )

            # 3. Verify unified native `ios-scrcpy` binary (--check) when built/buildable
            if sc_mod.find_native_binary():
                nproc = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(mcp_dir, "ios_scrcpy.py"),
                        "--check",
                        "--agent-url",
                        agent_url,
                        "--token",
                        expected_token,
                        "--json",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(nproc.returncode, 0, f"ios_scrcpy --check failed: {nproc.stdout}\n{nproc.stderr}")
                nres = json.loads(nproc.stdout)
                self.assertTrue(nres.get("ok"))
                expected_engine = "sdl2_videotoolbox" if platform.system() == "Darwin" else "sdl2_ffmpeg"
                self.assertEqual(nres.get("engine"), expected_engine)
                self.assertEqual(bool(nres.get("usb_watch_supported")), platform.system() == "Darwin")
                self.assertTrue(nres.get("usbmux_direct"))
                self.assertEqual(nres.get("rotation_math"), "pass")
                self.assertEqual(nres.get("coord_math"), "pass")
                self.assertEqual(nres.get("json_escape"), "pass")
                self.assertTrue(nres.get("agent_ok"))
                self.assertEqual(nres.get("agent_version"), "1.2.0")
        finally:
            if viewer_srv is not None:
                viewer_srv.shutdown()
                viewer_srv.server_close()
            agent_srv.shutdown()
            agent_srv.server_close()

    def test_20_multi_device_fleet_usbmux_and_gui(self):
        import http.server
        import socket
        import struct
        import threading
        import time
        import urllib.request

        mcp_dir = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy")
        for rel in (
            "usbmux.py",
            "fleet.py",
            "mobile_scrcpy_gui.py",
        ):
            self.assertTrue(os.path.isfile(os.path.join(mcp_dir, rel)), f"Missing multi-device file: {rel}")

        ci_wf = os.path.join(REPO_ROOT, ".github", "workflows", "build-ios-scrcpy.yml")
        self.assertTrue(os.path.isfile(ci_wf), "Missing GitHub Actions cross-platform build workflow")
        wf_txt = read_text(ci_wf)
        self.assertIn("windows-latest", wf_txt)
        self.assertIn("ubuntu-latest", wf_txt)
        self.assertTrue(any(k in wf_txt for k in ("macos-latest", "macos-15", "macos-14")))
        self.assertIn("ios-scrcpy.exe", wf_txt)

        if mcp_dir not in sys.path:
            sys.path.insert(0, mcp_dir)
        import fleet  # noqa: E402
        import usbmux  # noqa: E402

        # 1. Verify usbmuxd plist packet framing over a local loopback socketpair
        s_cli, s_srv = socket.socketpair()
        try:
            usbmux._send_plist(s_cli, {"MessageType": "Connect", "DeviceID": 7, "PortNumber": socket.htons(8099)}, tag=42)
            raw_hdr = s_srv.recv(16)
            total_len, ver, msg_type, tag = struct.unpack("<IIII", raw_hdr)
            self.assertEqual(ver, 1)
            self.assertEqual(msg_type, 8)
            self.assertEqual(tag, 42)
            body = s_srv.recv(total_len - 16)
            self.assertIn(b"Connect", body)
            self.assertIn(b"PortNumber", body)
            # Send reply back and verify _recv_plist
            usbmux._send_plist(s_srv, {"MessageType": "Result", "Number": 0}, tag=42)
            rep = usbmux._recv_plist(s_cli)
            self.assertEqual(rep.get("MessageType"), "Result")
            self.assertEqual(rep.get("Number"), 0)
        finally:
            s_cli.close()
            s_srv.close()

        # 2. Verify multi-device fleet registry migration, alias persistence, and grid tiling math
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "fleet.json")
            leg_path = os.path.join(td, "wifi.json")
            with open(leg_path, "w", encoding="utf-8") as f:
                json.dump({"agent_url": "http://192.168.1.50:8099", "token": "tokA123", "wifi_ip": "192.168.1.50", "udid": "UDID-AAA"}, f)

            reg = fleet.load_fleet_registry(path=reg_path, legacy_path=leg_path)
            self.assertEqual(reg["schema_version"], 2)
            self.assertIn("UDID-AAA", reg["devices"])

            fleet.upsert_device(
                {"id": "UDID-BBB", "platform": "ios", "udid": "UDID-BBB", "alias": "测试机2", "agent_url": "http://192.168.1.51:8099", "token": "tokB456"},
                path=reg_path,
                legacy_path=leg_path,
            )
            fleet.upsert_device(
                {"id": "192.168.1.60:5555", "platform": "android", "serial": "192.168.1.60:5555", "alias": "Pixel-8"},
                path=reg_path,
                legacy_path=leg_path,
            )
            fleet.set_device_alias("UDID-AAA", "主力13Pro", path=reg_path, legacy_path=leg_path)
            reg2 = fleet.load_fleet_registry(path=reg_path, legacy_path=leg_path)
            self.assertEqual(reg2["devices"]["UDID-AAA"]["alias"], "主力13Pro")
            self.assertEqual(reg2["devices"]["UDID-BBB"]["alias"], "测试机2")
            self.assertEqual(reg2["devices"]["192.168.1.60:5555"]["platform"], "android")
            self.assertTrue(fleet.remove_saved_device("UDID-BBB", path=reg_path, legacy_path=leg_path))
            self.assertNotIn("UDID-BBB", fleet.load_fleet_registry(path=reg_path, legacy_path=leg_path)["devices"])
            # Removing the LAST iOS device must also remove legacy ~/.ios_re_wifi.json so it never re-imports!
            self.assertTrue(fleet.remove_saved_device("UDID-AAA", path=reg_path, legacy_path=leg_path))
            self.assertFalse(os.path.isfile(leg_path), "Legacy wifi.json must be deleted when last iOS device is removed")
            self.assertNotIn("UDID-AAA", fleet.load_fleet_registry(path=reg_path, legacy_path=leg_path)["devices"])

            # Verify update_device_wifi replaces stale iOS IP in-place without duplicates
            class _HealthH(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    return
                def do_GET(self):
                    body = json.dumps({"ok": True, "agent": "ios-re-agent", "model_identifier": "iPhone10,2", "ios_version": "16.3.1", "device_name": "iPhone"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            h_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HealthH)
            threading.Thread(target=h_srv.serve_forever, daemon=True).start()
            try:
                fleet.upsert_device(
                    {"id": "wifi-192.168.0.201", "platform": "ios", "alias": "iPhone 8 Plus", "agent_url": "http://192.168.0.201:8099", "wifi_ip": "192.168.0.201", "wifi_port": 8099, "token": "tok1"},
                    path=reg_path,
                    legacy_path=leg_path,
                )
                fm_upd = fleet.FleetManager(registry_path=reg_path, legacy_wifi_path=leg_path)
                try:
                    new_port = h_srv.server_address[1]
                    upd = fm_upd.update_device_wifi(
                        {"id": "wifi-192.168.0.201", "platform": "ios", "agent_url": "http://192.168.0.201:8099", "wifi_ip": "192.168.0.201", "wifi_port": 8099, "alias": "iPhone 8 Plus", "token": "tok1"},
                        f"127.0.0.1:{new_port}",
                        token="",
                        alias="iPhone 8 Plus 改IP",
                    )
                    self.assertTrue(upd["ok"], upd)
                    reg_after = fleet.load_fleet_registry(path=reg_path, legacy_path=leg_path)
                    self.assertNotIn("wifi-192.168.0.201", reg_after["devices"])
                    new_id = upd["device"]["id"]
                    self.assertIn(new_id, reg_after["devices"])
                    self.assertEqual(reg_after["devices"][new_id]["alias"], "iPhone 8 Plus 改IP")
                    self.assertEqual(reg_after["devices"][new_id]["agent_url"], f"http://127.0.0.1:{new_port}")
                    # Removing it via FleetManager.remove_device must also clear legacy wifi.json
                    rm_res = fm_upd.remove_device(reg_after["devices"][new_id])
                    self.assertTrue(rm_res["ok"])
                    self.assertFalse(os.path.isfile(leg_path))
                finally:
                    fm_upd.cleanup()
            finally:
                h_srv.shutdown()
                h_srv.server_close()

            # Tiling positions must be 4 distinct non-overlapping rectangles
            tiles = fleet.compute_tile_positions(4, screen_w=1920, screen_h=1080, win_w=390, win_h=820)
            self.assertEqual(len(tiles), 4)
            for i in range(len(tiles)):
                for j in range(i + 1, len(tiles)):
                    x1, y1, w1, h1 = tiles[i]
                    x2, y2, w2, h2 = tiles[j]
                    overlap = not (x1 + w1 <= x2 or x2 + w2 <= x1 or y1 + h1 <= y2 or y2 + h2 <= y1)
                    self.assertFalse(overlap, f"Tiles {i} and {j} overlap: {tiles[i]} vs {tiles[j]}")

            # 3. Verify SyncHubServer normalized cross-resolution broadcast + JSON macro record & replay
            hits = {"A": [], "B": []}

            def _make_mock_phone(tag):
                class H(http.server.BaseHTTPRequestHandler):
                    def log_message(self, fmt, *args):
                        return

                    def do_POST(self):
                        ln = int(self.headers.get("Content-Length", "0") or "0")
                        body = json.loads(self.rfile.read(ln).decode("utf-8")) if ln else {}
                        hits[tag].append((self.path, body))
                        resp = b'{"ok":true}'
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(resp)))
                        self.end_headers()
                        self.wfile.write(resp)

                return H

            srv_a = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_phone("A"))
            srv_b = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_phone("B"))
            threading.Thread(target=srv_a.serve_forever, daemon=True).start()
            threading.Thread(target=srv_b.serve_forever, daemon=True).start()
            fm = fleet.FleetManager(registry_path=reg_path, legacy_wifi_path=leg_path)
            hub = fleet.SyncHubServer(fm)
            try:
                dev_a = {
                    "id": "dev-A", "platform": "ios", "online": True,
                    "agent_url": f"http://127.0.0.1:{srv_a.server_address[1]}",
                    "token": "", "screen": {"width": 390, "height": 844, "scale": 3.0},
                }
                dev_b = {
                    "id": "dev-B", "platform": "ios", "online": True,
                    "agent_url": f"http://127.0.0.1:{srv_b.server_address[1]}",
                    "token": "", "screen": {"width": 430, "height": 932, "scale": 3.0},
                }
                hub.configure_sync(enabled=True, master_id="dev-A", followers=[dev_a, dev_b])
                hub.start_macro()

                for ev in (
                    {"action": "tap", "nx": 0.5, "ny": 0.5, "duration": 0.05},
                    {"action": "type", "text": "hello同步", "method": "auto"},
                ):
                    req = urllib.request.Request(
                        hub.url,
                        data=json.dumps(ev).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=4) as r:
                        self.assertEqual(r.status, 200)

                deadline = time.time() + 4.0
                while len(hits["B"]) < 2 and time.time() < deadline:
                    time.sleep(0.05)

                # Master A must NOT be echoed; follower B must get resolution-scaled tap (215, 466) + type
                self.assertEqual(len(hits["A"]), 0)
                self.assertEqual(len(hits["B"]), 2)
                b_by_path = {p: body for p, body in hits["B"]}
                self.assertAlmostEqual(b_by_path["/tap"]["x"], 215.0, delta=1.0)
                self.assertAlmostEqual(b_by_path["/tap"]["y"], 466.0, delta=1.0)
                self.assertEqual(b_by_path["/type"]["text"], "hello同步")

                macro_path = os.path.join(td, "macro.json")
                ev_list = hub.stop_macro(save_path=macro_path)
                self.assertEqual(len(ev_list), 2)
                self.assertTrue(os.path.isfile(macro_path))

                # Replay macro to BOTH devices
                rep_res = hub.replay_macro(macro_path, [dev_a, dev_b], speed=2.0)
                self.assertTrue(rep_res["ok"])
                self.assertEqual(len(hits["A"]), 2)
                self.assertEqual(len(hits["B"]), 4)
            finally:
                hub.close()
                fm.cleanup()
                srv_a.shutdown()
                srv_a.server_close()
                srv_b.shutdown()
                srv_b.server_close()

        # 4. Verify cross-platform first-run environment checker (Win / macOS / Linux) & stylesheets
        import mobile_scrcpy_gui as gui_mod  # noqa: E402

        self.assertIn("EnvErrBadge", gui_mod.build_apple_stylesheet(False))
        self.assertIn("EnvErrBadge", gui_mod.build_apple_stylesheet(True))

        win_rep = gui_mod.check_platform_environment(
            sys_name="Windows",
            probes={"adb": True, "scrcpy": True, "scrcpy_bundled": True, "native_ios": True, "usbmux": False},
        )
        self.assertEqual(win_rep["platform_label"], "Windows")
        self.assertEqual(win_rep["missing_count"], 0)
        self.assertEqual(win_rep["optional_count"], 1)
        self.assertTrue(any("Apple" in it["name"] and it["open_url"] for it in win_rep["items"]))

        mac_rep = gui_mod.check_platform_environment(
            sys_name="Darwin",
            probes={"adb": False, "scrcpy": False, "mac_ios_app": True, "usbmux": True},
        )
        self.assertEqual(mac_rep["platform_label"], "macOS")
        self.assertEqual(mac_rep["optional_count"], 1)
        self.assertTrue(any("brew install scrcpy" in it["copy_cmd"] for it in mac_rep["items"]))

        lin_rep = gui_mod.check_platform_environment(
            sys_name="Linux",
            probes={"adb": True, "scrcpy": False, "scrcpy_glibc_mismatch": True, "native_ios": True, "usbmux": False},
        )
        self.assertEqual(lin_rep["platform_label"], "Linux")
        self.assertEqual(lin_rep["missing_count"], 1)
        self.assertEqual(lin_rep["optional_count"], 1)
        self.assertTrue(any("sudo apt install -y scrcpy" in it["copy_cmd"] for it in lin_rep["items"]))
        self.assertTrue(any("sudo apt install -y usbmuxd" in it["copy_cmd"] for it in lin_rep["items"]))

        # 5. Verify GUI headless self-check (runs cleanly when Qt binding is installed)
        gui_proc = subprocess.run(
            [sys.executable, os.path.join(mcp_dir, "mobile_scrcpy_gui.py"), "--check", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        gui_res = json.loads(gui_proc.stdout)
        self.assertIn("sync_hub_port", gui_res)
        self.assertIn("env_check", gui_res)
        self.assertEqual(len(gui_res["tile_sample_4"]), 4)
        if gui_res.get("qt_binding"):
            self.assertEqual(gui_proc.returncode, 0)
            self.assertTrue(gui_res["ok"])
            self.assertEqual(gui_res.get("ai_workbench_tools"), 10)
            self.assertEqual(gui_res.get("ai_bundled_skills"), 9)

    def test_21_ai_re_workbench_agent_and_ui(self):
        import hashlib
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        mcp_dir = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy")
        if mcp_dir not in sys.path:
            sys.path.insert(0, mcp_dir)
        import ai_workbench_ui  # noqa: E402
        import fleet  # noqa: E402
        import mobile_scrcpy_gui as gui_mod  # noqa: E402
        import re_agent  # noqa: E402

        # 1. CC-Switch multi-provider store, v1 migration, CRUD, presets & secret redaction
        with tempfile.TemporaryDirectory() as td:
            v1_file = os.path.join(td, "v1_cfg.json")
            with open(v1_file, "w", encoding="utf-8") as fh:
                json.dump({"preset": "deepseek", "provider": "openai_compat", "model": "deepseek-chat", "api_key": "sk-v1-legacy-9999"}, fh)
            migrated_store = re_agent.load_ai_store(path=v1_file)
            self.assertEqual(migrated_store["version"], 2)
            self.assertEqual(len(migrated_store["providers"]), 1)
            self.assertEqual(re_agent.load_ai_config(path=v1_file)["api_key"], "sk-v1-legacy-9999")

            cfg_file = os.path.join(td, "ai_cfg.json")
            saved = re_agent.save_ai_config(
                {"preset": "deepseek", "provider": "openai_compat", "model": "deepseek-chat", "api_key": "sk-test-secret-123456"},
                path=cfg_file,
            )
            loaded = re_agent.load_ai_config(path=cfg_file)
            self.assertEqual(loaded["model"], "deepseek-chat")
            self.assertEqual(loaded["api_key"], "sk-test-secret-123456")
            self.assertEqual(saved["provider"], "openai_compat")
            self.assertGreaterEqual(len(re_agent.PROVIDER_PRESETS), 14)

            p_new = re_agent.create_provider_from_preset("siliconflow", custom_name="硅基主力")
            p_new["api_key"] = "sk-sf-test"
            st1 = re_agent.upsert_provider(p_new, make_active=True, path=cfg_file)
            self.assertEqual(st1["active_id"], p_new["id"])
            st2, dup = re_agent.duplicate_provider(p_new["id"], path=cfg_file)
            self.assertIsNotNone(dup)
            self.assertIn("副本", dup["name"])
            st3 = re_agent.set_active_provider(dup["id"], path=cfg_file)
            self.assertEqual(st3["active_id"], dup["id"])
            st4 = re_agent.delete_provider(dup["id"], path=cfg_file)
            self.assertNotEqual(st4["active_id"], dup["id"])

            redacted = re_agent.redact_secrets("Auth failed for sk-test-secret-123456!", ["sk-test-secret-123456"])
            self.assertNotIn("sk-test-secret-123456", redacted)
            self.assertIn("***", redacted)

            skills = re_agent.list_available_skills()
            self.assertEqual(len(skills), 9)
            self.assertIn("protocol-sign-reconstruct", skills)
            self.assertIn("ios-macho-re", skills)
            sk_txt = re_agent.read_skill_content("protocol-sign-reconstruct")
            self.assertTrue(sk_txt and len(sk_txt) > 200)

            # 2. Traffic inspect & diff on real MitmCaptureManager flows.jsonl + raw_http_path schema
            ev_log = []
            fm = fleet.FleetManager()
            tb = re_agent.REToolbox(fm, lambda: None, os.path.join(td, "tb_sess"), ev_log.append)
            cap_dir = os.path.join(tb.session_dir, "capture")
            flows_dir = os.path.join(cap_dir, "flows")
            os.makedirs(flows_dir, exist_ok=True)
            raw1 = os.path.join(flows_dir, "flow-000001.http")
            raw2 = os.path.join(flows_dir, "flow-000002.http")
            with open(raw1, "wb") as fh:
                fh.write(b'POST /v1/feed?app_id=1001&ts=1700000001 HTTP/1.1\r\nHost: api.demo.test\r\n\r\n{"page":1,"nonce":"n1"}')
            with open(raw2, "wb") as fh:
                fh.write(b'POST /v1/feed?app_id=1001&ts=1700000009 HTTP/1.1\r\nHost: api.demo.test\r\n\r\n{"page":1,"nonce":"n2"}')
            cap_path = os.path.join(cap_dir, "flows.jsonl")
            with open(cap_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "flow_id": "flow-000001",
                    "method": "POST",
                    "host": "api.demo.test",
                    "path": "/v1/feed",
                    "full_path": "/v1/feed?app_id=1001&ts=1700000001",
                    "status_code": 200,
                    "request_headers": {"X-Sign": "aaa111", "User-Agent": "DemoApp/1.0"},
                    "raw_http_path": raw1,
                }) + "\n")
                fh.write(json.dumps({
                    "flow_id": "flow-000002",
                    "method": "POST",
                    "host": "api.demo.test",
                    "path": "/v1/feed",
                    "full_path": "/v1/feed?app_id=1001&ts=1700000009",
                    "status_code": 200,
                    "request_headers": {"X-Sign": "bbb222", "User-Agent": "DemoApp/1.0"},
                    "raw_http_path": raw2,
                }) + "\n")
            insp = tb.execute("traffic_inspect", {"host": "api.demo.test"})
            self.assertTrue(insp["ok"])
            self.assertEqual(insp["matched_count"], 2)
            diff = tb.execute("traffic_diff", {"index_a": 0, "index_b": 1})
            self.assertTrue(diff["ok"])
            changed_names = {c["field"] for c in diff["changing_fields"]}
            self.assertIn("header:X-Sign", changed_names)
            self.assertIn("query:ts", changed_names)
            self.assertIn("json:nonce", changed_names)
            self.assertGreaterEqual(diff["static_field_count"], 2)
            tb.cleanup()
            fm.cleanup()

            # 3. Mock multi-protocol LLM server (OpenAI-compat + Anthropic + Gemini) + Mock iOS agent
            expected_sig = hashlib.md5(b"demo_payload_1700000001").hexdigest()
            import struct as _st
            import zlib as _zl

            def _png_chunk(ctype, data):
                return _st.pack("!I", len(data)) + ctype + data + _st.pack("!I", _zl.crc32(ctype + data) & 0xFFFFFFFF)

            _w, _h = 64, 64
            _raw_rows = b"".join(
                b"\x00" + b"".join(bytes([(x * 7 + y) % 256, (y * 11 + x) % 256, ((x ^ y) * 5) % 256]) for x in range(_w))
                for y in range(_h)
            )
            padded_png = (
                b"\x89PNG\r\n\x1a\n"
                + _png_chunk(b"IHDR", _st.pack("!IIBBBBB", _w, _h, 8, 2, 0, 0, 0))
                + _png_chunk(b"IDAT", _zl.compress(_raw_rows))
                + _png_chunk(b"IEND", b"")
            )
            turn_counter = {"n": 0, "oai_saw_image_fallback": False, "taps": []}

            class _MockHandler(BaseHTTPRequestHandler):
                def log_message(self, *_a):
                    pass

                def do_GET(self):
                    if self.path.startswith("/v1beta/models"):
                        assert self.headers.get("x-goog-api-key") == "gem-key"
                        self._send_json(200, {"models": [{"name": "models/gemini-2.5-pro"}, {"name": "models/gemini-2.5-flash"}]})
                        return
                    if self.path == "/v1/models":
                        if self.headers.get("x-api-key") == "ant-key":
                            assert self.headers.get("anthropic-version") == "2023-06-01"
                            self._send_json(200, {"data": [{"id": "claude-sonnet-4-20250514"}]})
                            return
                        # OpenAI / NewAPI mock with non-chat filtering
                        self._send_json(200, {
                            "data": [
                                {"id": "deepseek-chat", "supported_endpoint_types": ["openai"]},
                                {"id": "gpt-4o", "supported_endpoint_types": ["openai"]},
                                {"id": "dall-e-3", "supported_endpoint_types": ["image-generation"]},
                                {"id": "text-embedding-3-large", "supported_endpoint_types": ["embeddings"]},
                            ]
                        })
                        return
                    if self.path.startswith("/frontmost"):
                        raw = json.dumps({
                            "frontmost_bundle_id": "com.demo.retarget",
                            "screen": {"width": 390, "height": 844},
                        }).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(raw)
                        return
                    if self.path.startswith("/screenshot"):
                        self.send_response(200)
                        self.send_header("Content-Type", "image/png")
                        self.end_headers()
                        self.wfile.write(padded_png)
                        return
                    self.send_response(404)
                    self.end_headers()

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0") or 0)
                    body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

                    if self.path == "/tap":
                        turn_counter["taps"].append(body)
                        self._send_json(200, {"ok": True})
                        return

                    # Anthropic mock
                    if self.path.endswith("/v1/messages"):
                        assert self.headers.get("x-api-key") == "ant-key"
                        resp = {
                            "content": [
                                {"type": "text", "text": "Anthropic OK"},
                                {"type": "tool_use", "id": "tu_1", "name": "load_skill", "input": {"skill_name": "ios-macho-re"}},
                            ]
                        }
                        self._send_json(200, resp)
                        return

                    # Gemini mock
                    if ":generateContent" in self.path:
                        assert "key=gem-key" in self.path
                        resp = {
                            "candidates": [{
                                "content": {
                                    "parts": [
                                        {"text": "Gemini OK"},
                                        {"functionCall": {"name": "device_observe", "args": {"note": "check"}}},
                                    ]
                                }
                            }]
                        }
                        self._send_json(200, resp)
                        return

                    # OpenAI-compat mock with vision-rejection fallback + full 4-turn RE loop
                    if self.path.endswith("/chat/completions"):
                        msgs = body.get("messages") or []
                        has_img = any(
                            isinstance(m.get("content"), list)
                            and any(p.get("type") == "image_url" for p in m["content"])
                            for m in msgs
                        )
                        if has_img and not turn_counter["oai_saw_image_fallback"]:
                            turn_counter["oai_saw_image_fallback"] = True
                            self._send_json(400, {"error": {"message": "image_url is not supported by this text model"}})
                            return

                        turn_counter["n"] += 1
                        t = turn_counter["n"]
                        if t == 1:
                            msg = {
                                "content": "先观察真机当前画面并点击登录按钮。",
                                "tool_calls": [
                                    {
                                        "id": "c1",
                                        "type": "function",
                                        "function": {"name": "device_observe", "arguments": json.dumps({"note": "初始页面"})},
                                    },
                                    {
                                        "id": "c1b",
                                        "type": "function",
                                        "function": {"name": "device_act", "arguments": json.dumps({"action": "tap", "x": 195, "y": 422, "wait_after": 0})},
                                    },
                                ],
                            }
                        elif t == 2:
                            msg = {
                                "content": "检测到登录页，暂停请人工输入验证码。",
                                "tool_calls": [{
                                    "id": "c2",
                                    "type": "function",
                                    "function": {"name": "ask_human_checkpoint", "arguments": json.dumps({"reason": "请完成短信登录"})},
                                }],
                            }
                        elif t == 3:
                            bad_code = "print('wrong_sig')"
                            good_code = "import hashlib\nprint(hashlib.md5(b'demo_payload_1700000001').hexdigest())\n"
                            msg = {
                                "content": "开始验证算法 1:1 对齐并写入证据链。",
                                "tool_calls": [
                                    {
                                        "id": "c3a",
                                        "type": "function",
                                        "function": {
                                            "name": "run_python_verify",
                                            "arguments": json.dumps({"label": "初版失败样本", "code": bad_code, "expected": expected_sig}),
                                        },
                                    },
                                    {
                                        "id": "c3b",
                                        "type": "function",
                                        "function": {
                                            "name": "run_python_verify",
                                            "arguments": json.dumps({"label": "X-Sign MD5 1:1", "code": good_code, "expected": expected_sig}),
                                        },
                                    },
                                    {
                                        "id": "c3c",
                                        "type": "function",
                                        "function": {
                                            "name": "record_evidence",
                                            "arguments": json.dumps({
                                                "category": "algorithm",
                                                "title": "X-Sign 明文入参已确认",
                                                "detail": "MD5('demo_payload_' + ts)",
                                            }),
                                        },
                                    },
                                ],
                            }
                        else:
                            msg = {"content": "已完成 1:1 校验，X-Sign 还原脚本验证通过！"}
                        self._send_json(200, {"choices": [{"message": msg}]})
                        return

                    self.send_response(404)
                    self.end_headers()

                def _send_json(self, code, obj):
                    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(raw)

            srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base_url = f"http://127.0.0.1:{port}"
            try:
                # Direct protocol checks for Anthropic & Gemini adapters + CC-Switch fetch_models & speedtest
                fm_oai = re_agent.fetch_models({
                    "provider": "openai_compat",
                    "base_url": f"{base_url}/anthropic",  # tests compat-suffix stripping -> /v1/models
                    "api_key": "sk-mock",
                })
                self.assertTrue(fm_oai["ok"], fm_oai)
                self.assertEqual(fm_oai["models"], ["deepseek-chat", "gpt-4o"])  # image-generation & embeddings filtered out

                fm_ant = re_agent.fetch_models({
                    "provider": "anthropic",
                    "base_url": base_url,
                    "api_key": "ant-key",
                })
                self.assertTrue(fm_ant["ok"], fm_ant)
                self.assertEqual(fm_ant["models"], ["claude-sonnet-4-20250514"])

                fm_gem = re_agent.fetch_models({
                    "provider": "gemini",
                    "base_url": base_url,
                    "api_key": "gem-key",
                })
                self.assertTrue(fm_gem["ok"], fm_gem)
                self.assertEqual(fm_gem["models"], ["gemini-2.5-flash", "gemini-2.5-pro"])

                sp_res = re_agent.speedtest_endpoints([f"{base_url}/frontmost", "http://127.0.0.1:1"])
                self.assertEqual(len(sp_res), 2)
                self.assertTrue(sp_res[0]["ok"])
                self.assertIsNotNone(sp_res[0]["latency_ms"])
                self.assertFalse(sp_res[1]["ok"])

                ant_res = re_agent.call_llm(
                    {"provider": "anthropic", "base_url": base_url, "api_key": "ant-key", "model": "claude-test"},
                    "sys",
                    [{"role": "user", "text": "hi"}],
                )
                self.assertEqual(ant_res["text"], "Anthropic OK")
                self.assertEqual(ant_res["tool_calls"][0]["name"], "load_skill")

                gem_res = re_agent.call_llm(
                    {"provider": "gemini", "base_url": base_url, "api_key": "gem-key", "model": "gemini-test"},
                    "sys",
                    [{"role": "user", "text": "hi"}],
                )
                self.assertEqual(gem_res["text"], "Gemini OK")
                self.assertEqual(gem_res["tool_calls"][0]["name"], "device_observe")

                # Full closed-loop ReverseAgentSession test
                fm2 = fleet.FleetManager()
                mock_dev = {
                    "id": "wifi-mock-ios",
                    "platform": "ios",
                    "name": "iPhone 13 Pro",
                    "model": "iPhone14,2",
                    "os_version": "16.5",
                    "transport": "wifi",
                    "online": True,
                    "agent_url": base_url,
                    "token": "",
                    "screen": {"width": 390, "height": 844},
                }
                events = []
                done_ev = threading.Event()
                sess_ref = {}

                def _on_ev(ev):
                    events.append(ev)
                    if ev.get("type") == "human_checkpoint":
                        threading.Timer(0.05, lambda: sess_ref["s"].confirm_human_checkpoint("已完成短信登录")).start()
                    elif ev.get("type") == "finished":
                        done_ev.set()

                sess = re_agent.ReverseAgentSession(fm2, lambda: mock_dev, _on_ev)
                sess_ref["s"] = sess
                ok_start = sess.send_user_message(
                    "帮我分析 X-Sign 并校验",
                    {
                        "provider": "openai_compat",
                        "base_url": f"{base_url}/v1",
                        "api_key": "sk-mock",
                        "model": "gpt-4o",
                        "vision": True,
                        "max_steps": 8,
                    },
                )
                self.assertTrue(ok_start)
                self.assertTrue(done_ev.wait(timeout=15), f"Agent did not finish; events={events}")

                etypes = [e.get("type") for e in events]
                self.assertIn("screenshot", etypes)
                self.assertIn("human_checkpoint", etypes)
                self.assertIn("verify", etypes)
                self.assertIn("evidence", etypes)
                self.assertNotIn("error", etypes)
                self.assertTrue(turn_counter["oai_saw_image_fallback"])
                self.assertEqual(len(turn_counter["taps"]), 1)
                self.assertAlmostEqual(turn_counter["taps"][0]["x"], 195.0, delta=1.0)
                self.assertAlmostEqual(turn_counter["taps"][0]["y"], 422.0, delta=1.0)
                verifies = [e for e in events if e.get("type") == "verify"]
                self.assertEqual(len(verifies), 2)
                self.assertFalse(verifies[0]["matched"])
                self.assertTrue(verifies[1]["matched"])

                rep_path = sess.toolbox.export_markdown_report(sess.last_goal, sess.last_summary)
                self.assertTrue(os.path.isfile(rep_path))
                rep_txt = read_text(rep_path)
                self.assertIn("X-Sign MD5 1:1", rep_txt)
                self.assertIn(expected_sig, rep_txt)

                # 4. Qt UI card rendering & stylesheet smoke check
                self.assertIn("AIWorkbenchPanel", gui_mod.build_apple_stylesheet(False))
                self.assertIn("AICheckpointCard", gui_mod.build_apple_stylesheet(True))
                if ai_workbench_ui.QT_BINDING is not None:
                    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
                    app = ai_workbench_ui.QtWidgets.QApplication.instance() or ai_workbench_ui.QtWidgets.QApplication([])
                    panel = ai_workbench_ui.AIWorkbenchPanel(fm2)
                    try:
                        panel.set_devices([mock_dev], primary_id=mock_dev["id"])
                        for ev in events:
                            panel._on_agent_event(ev)
                        panel._on_agent_event({"type": "error", "message": "HTTP 401 unauthorized"})
                        self.assertGreaterEqual(panel.timeline_lay.count(), 6)
                    finally:
                        panel.shutdown()
                        panel.close()
                        panel.deleteLater()
                sess.toolbox.cleanup()
                fm2.cleanup()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_22_traffic_capture_and_ui(self):
        """Verify upgraded mitm_capture_addon, built-in fallback HTTP proxy, LAN IP filter, shared REToolbox & Traffic UI."""
        import gzip
        import http.client
        import http.server
        import socketserver
        import threading

        mcp_dir = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy")
        if mcp_dir not in sys.path:
            sys.path.insert(0, mcp_dir)

        import drivers
        import fleet
        import mitm_capture_addon
        import mobile_scrcpy_gui as gui_mod
        import re_agent
        import traffic_ui

        # 1. LAN IP helper must reject VPN/Clash TUN fake-IP (198.18.0.0/15) & link-local
        self.assertFalse(drivers._is_usable_lan_ipv4("198.18.0.1"))
        self.assertFalse(drivers._is_usable_lan_ipv4("198.19.12.3"))
        self.assertFalse(drivers._is_usable_lan_ipv4("169.254.10.20"))
        self.assertFalse(drivers._is_usable_lan_ipv4("127.0.0.1"))
        self.assertTrue(drivers._is_usable_lan_ipv4("192.168.0.201"))
        self.assertTrue(drivers._is_usable_lan_ipv4("10.0.0.8"))

        # 2. Upgraded mitm_capture_addon saves both .http and .resp.http + duration_ms + response_headers
        class _MockHeaders:
            def __init__(self, pairs):
                self._pairs = list(pairs)

            def items(self, multi=True):
                return list(self._pairs)

        class _MockReq:
            method = "POST"
            scheme = "https"
            pretty_host = "api.demo.test"
            host = "api.demo.test"
            path = "/v1/login?sign=abc123"
            pretty_url = "https://api.demo.test/v1/login?sign=abc123"
            headers = _MockHeaders([("Content-Type", "application/json"), ("X-Sign", "abc123")])
            raw_content = b'{"user":"muyang"}'
            timestamp_start = 1000.100

            def get_content(self, strict=False):
                return self.raw_content

        class _MockResp:
            status_code = 200
            reason = "OK"
            headers = _MockHeaders([("Content-Type", "application/json; charset=utf-8"), ("X-Req-Id", "req-9")])
            raw_content = b'{"ok":true,"token":"tok_xyz"}'
            timestamp_end = 1000.155

            def get_content(self, strict=False):
                return self.raw_content

        class _MockFlow:
            request = _MockReq()
            response = _MockResp()

        with tempfile.TemporaryDirectory() as td:
            addon = mitm_capture_addon.IosReCaptureAddon()
            addon.capture_dir = td
            addon.response(_MockFlow())
            with open(os.path.join(td, "flows.jsonl"), "r", encoding="utf-8") as fh:
                rec = json.loads(fh.readline())
            self.assertEqual(rec["scheme"], "https")
            self.assertEqual(rec["duration_ms"], 55)
            self.assertEqual(rec["content_type"], "application/json")
            self.assertEqual(rec["response_headers"]["X-Req-Id"], "req-9")
            self.assertTrue(os.path.isfile(rec["raw_http_path"]))
            self.assertTrue(os.path.isfile(rec["raw_resp_path"]))

            # 3. End-to-end real HTTP capture via built-in zero-dep FallbackHttpProxyServer
            class _OriginHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    pass

                def do_POST(self):
                    ln = int(self.headers.get("Content-Length") or 0)
                    _ = self.rfile.read(ln) if ln > 0 else b""
                    payload = gzip.compress(json.dumps({"ok": True, "sign_valid": True, "echo": self.path}).encode("utf-8"))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

            class _ReuseSrv(socketserver.TCPServer):
                allow_reuse_address = True

            origin = _ReuseSrv(("127.0.0.1", 0), _OriginHandler)
            origin_port = origin.server_address[1]
            ot = threading.Thread(target=origin.serve_forever, daemon=True)
            ot.start()

            cap_dir = os.path.join(td, "live_cap")
            mgr = drivers.MitmCaptureManager()
            try:
                st = mgr.start(capture_dir=cap_dir, port=0, exclude_hosts=[], prefer_fallback=True)
                self.assertTrue(st["ok"], f"Fallback proxy start failed: {st}")
                self.assertEqual(st["engine"], "builtin_http")
                self.assertTrue(mgr.is_running())
                p_port = st["port"]

                def _send_via_proxy():
                    conn = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
                    try:
                        conn.request(
                            "POST",
                            f"http://127.0.0.1:{origin_port}/api/v2/check?sign=deadbeef",
                            body=b'{"uid":42,"action":"verify"}',
                            headers={
                                "Host": f"127.0.0.1:{origin_port}",
                                "Content-Type": "application/json",
                                "X-Custom-Token": "tok42",
                            },
                        )
                        r = conn.getresponse()
                        return r.status, r.read()
                    finally:
                        conn.close()

                st_code, raw_gz = _send_via_proxy()
                self.assertEqual(st_code, 200)
                self.assertEqual(json.loads(gzip.decompress(raw_gz).decode("utf-8"))["sign_valid"], True)

                listed = mgr.list_flows(limit=10)
                self.assertTrue(listed["ok"])
                self.assertEqual(listed["count"], 1)
                flow = listed["flows"][0]
                self.assertEqual(flow["method"], "POST")
                self.assertEqual(flow["status_code"], 200)
                self.assertIn("sign=deadbeef", flow["full_path"])

                detail = mgr.read_flow_detail(flow)
                self.assertIn('"uid": 42', detail["request_body"])
                self.assertIn('"sign_valid": true', detail["response_body"])
                self.assertIn("curl -X POST", detail["curl"])
                self.assertIn("X-Custom-Token: tok42", detail["curl"])

                # Shared MitmCaptureManager visibility in REToolbox (and cleanup must not kill external mgr)
                fm = fleet.FleetManager()
                tb = re_agent.REToolbox(fm, lambda: None, os.path.join(td, "sess"), lambda _e: None, mitm_mgr=mgr)
                insp = tb._tool_traffic_inspect({"keyword": "deadbeef"})
                self.assertTrue(insp["ok"])
                self.assertEqual(insp["matched_count"], 1)
                tb.cleanup()
                self.assertTrue(mgr.is_running(), "REToolbox.cleanup() must not stop externally owned MitmCaptureManager")
                fm.cleanup()

                # Verify pause filter blocks subsequent capture
                mgr.update_filter(paused=True)
                st_code2, _ = _send_via_proxy()
                self.assertEqual(st_code2, 200)
                self.assertEqual(mgr.list_flows(limit=10)["count"], 1)

                # 4. Qt TrafficCapturePanel live polling + filter + AI prompt handoff smoke test
                self.assertIn("TrafficTable", gui_mod.build_apple_stylesheet(False))
                self.assertIn("TrafficTabs", gui_mod.build_apple_stylesheet(True))
                if traffic_ui.QT_BINDING is not None:
                    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
                    app = traffic_ui.QtWidgets.QApplication.instance() or traffic_ui.QtWidgets.QApplication([])
                    sent_prompts = []
                    panel = traffic_ui.TrafficCapturePanel(
                        mitm_mgr=mgr,
                        on_send_to_ai=lambda p: sent_prompts.append(p),
                        skip_startup_timers=True,
                    )
                    try:
                        panel._poll_new_flows()
                        self.assertEqual(panel.table.rowCount(), 1)
                        panel.table.selectRow(0)
                        self.assertIn("sign_valid", panel.view_resp.toPlainText())
                        self.assertIn("curl -X POST", panel.view_curl.toPlainText())
                        panel._send_selected_to_ai()
                        self.assertEqual(len(sent_prompts), 1)
                        self.assertIn("deadbeef", sent_prompts[0])
                        panel.edit_search.setText("nonexistent_host_xyz")
                        self.assertEqual(panel.table.rowCount(), 0)
                        panel.edit_search.setText("check")
                        self.assertEqual(panel.table.rowCount(), 1)
                        panel.action_clear_flows()
                        self.assertEqual(panel.table.rowCount(), 0)
                    finally:
                        panel.shutdown()
                        panel.close()
                        panel.deleteLater()
            finally:
                mgr.stop()
                self.assertFalse(mgr.is_running())
                origin.shutdown()
                origin.server_close()

    def test_23_muproxy_go_engine_pro_features(self):
        """Verify self-developed Go muproxy-core HTTPS MITM, cert portal, Map Local, Replay, Breakpoint, Protobuf & Diff."""
        import http.client
        import http.server
        import socketserver
        import ssl
        import struct
        import threading
        import time

        mcp_dir = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy")
        if mcp_dir not in sys.path:
            sys.path.insert(0, mcp_dir)

        import drivers
        import muproxy_utils

        # 1. Verify schemaless Protobuf + gRPC wire-format decoder
        # Construct protobuf: field 1 (varint) = 10086, field 2 (string) = "muyang", field 3 (nested msg { field 1 = "sig99" })
        def _varint(v):
            out = bytearray()
            while True:
                b = v & 0x7F
                v >>= 7
                if v:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    return bytes(out)

        inner_pb = b"\x0a\x05sig99"
        pb_raw = b"\x08" + _varint(10086) + b"\x12\x06muyang" + b"\x1a" + _varint(len(inner_pb)) + inner_pb
        ok_pb, pb_txt = muproxy_utils.decode_protobuf_raw(pb_raw)
        self.assertTrue(ok_pb)
        self.assertIn("10086", pb_txt)
        self.assertIn("muyang", pb_txt)
        self.assertIn("sig99", pb_txt)

        grpc_raw = b"\x00" + struct.pack(">I", len(pb_raw)) + pb_raw
        ok_grpc, grpc_txt = muproxy_utils.decode_protobuf_raw(grpc_raw)
        self.assertTrue(ok_grpc)
        self.assertIn("gRPC frame stripped", grpc_txt)
        self.assertIn("sig99", grpc_txt)

        # 2. Verify 2-flow Diff & AI prompt builder
        fa = {"flow_id": "flow-1", "method": "POST", "url": "https://api.test/v1?page=1&sign=aaa", "status_code": 200}
        fb = {"flow_id": "flow-2", "method": "POST", "url": "https://api.test/v1?page=1&sign=bbb", "status_code": 200}
        da = {"request_headers": {"X-Argus": "v1", "User-Agent": "iOS"}, "request_body": '{"uid":1,"ts":100}'}
        db = {"request_headers": {"X-Argus": "v2", "User-Agent": "iOS"}, "request_body": '{"uid":1,"ts":200}'}
        diff_res = muproxy_utils.diff_flows(fa, da, fb, db)
        self.assertEqual(set(diff_res["dynamic_candidates"]), {"Query.sign", "Header.X-Argus", "Body.ts"})
        ai_prompt = muproxy_utils.build_diff_ai_prompt(diff_res)
        self.assertIn("Query.sign", ai_prompt)
        self.assertIn("Header.X-Argus", ai_prompt)

        # 3. Verify pure-Python ISO QR matrix
        qrm = muproxy_utils.generate_qr_matrix("http://192.168.0.201:8080/cert")
        self.assertGreaterEqual(len(qrm), 25)
        self.assertEqual(len(qrm), len(qrm[0]))
        self.assertTrue(qrm[0][0] and qrm[0][6] and qrm[6][0])

        # 4. Build/locate self-developed Go `muproxy-core` & test live self-test + E2E features
        muproxy_bin = drivers.ensure_muproxy_core_built()
        if not muproxy_bin:
            self.skipTest("Go compiler & prebuilt muproxy-core not present in this environment")

        st_run = subprocess.run([muproxy_bin, "--self-test"], capture_output=True, text=True, timeout=20)
        self.assertEqual(st_run.returncode, 0, st_run.stderr)
        st_json = json.loads(st_run.stdout.strip())
        self.assertTrue(st_json["ok"])
        self.assertEqual(st_json["engine"], "muproxy_go")
        self.assertEqual(st_json["https_mitm"], "pass")

        seen_requests = []

        class _TestOrigin(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(ln).decode("utf-8", errors="replace") if ln > 0 else ""
                seen_requests.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})
                out = json.dumps({"ok": True, "echo_body": body, "bp_hdr": self.headers.get("X-BP-Edited", "")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        class _ReuseTCP(socketserver.TCPServer):
            allow_reuse_address = True

        origin = _ReuseTCP(("127.0.0.1", 0), _TestOrigin)
        origin_port = origin.server_address[1]
        threading.Thread(target=origin.serve_forever, daemon=True).start()

        mgr = drivers.MitmCaptureManager()
        with tempfile.TemporaryDirectory() as td:
            try:
                res = mgr.start(capture_dir=td, port=0, exclude_hosts=[])
                self.assertTrue(res["ok"], f"muproxy-core failed: {res}")
                self.assertEqual(res["engine"], "muproxy_go")
                self.assertTrue(res["https_decrypt"])
                p_port = res["port"]

                # 4a. Cert Portal & iOS .mobileconfig endpoints
                c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
                try:
                    c.request("GET", "/cert")
                    r = c.getresponse()
                    self.assertEqual(r.status, 200)
                    self.assertIn("MuProxy Root CA", r.read().decode("utf-8"))
                    c.close()

                    c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
                    c.request("GET", "/muproxy.mobileconfig")
                    r2 = c.getresponse()
                    self.assertEqual(r2.status, 200)
                    self.assertIn("com.apple.security.root", r2.read().decode("utf-8"))
                finally:
                    c.close()

                # 4b. Map Local Mock rule
                mgr.set_rewrite_rules([{
                    "name": "mock-vip",
                    "enabled": True,
                    "phase": "map_local",
                    "host_pattern": "127.0.0.1",
                    "path_pattern": "/vip_status",
                    "mock_status": 200,
                    "mock_body": '{"vip":true,"level":99}',
                }])
                c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
                try:
                    c.request("GET", f"http://127.0.0.1:{origin_port}/vip_status", headers={"Host": f"127.0.0.1:{origin_port}"})
                    rm = c.getresponse()
                    self.assertEqual(rm.status, 200)
                    self.assertEqual(json.loads(rm.read().decode("utf-8"))["level"], 99)
                finally:
                    c.close()

                # 4c. Live Request Replay via Control API
                rep = mgr.replay_request(
                    "POST",
                    f"http://127.0.0.1:{origin_port}/replay_test",
                    headers={"Content-Type": "application/json", "X-Replay-Check": "yes"},
                    body='{"replayed":1}',
                )
                self.assertTrue(rep["ok"], f"Replay failed: {rep}")
                self.assertEqual(rep["flow"]["status_code"], 200)
                self.assertTrue(rep["flow"]["replayed"])
                self.assertEqual(json.loads(rep["response_body"])["echo_body"], '{"replayed":1}')

                # 4d. Live Interactive Breakpoint pause -> edit -> continue!
                mgr.set_breakpoint_rules([{
                    "name": "bp-post",
                    "enabled": True,
                    "host_pattern": "127.0.0.1",
                    "path_pattern": "/bp_target",
                    "method": "POST",
                    "break_request": True,
                    "break_response": False,
                }])
                bp_result = {}

                def _client_call():
                    cc = http.client.HTTPConnection("127.0.0.1", p_port, timeout=8)
                    try:
                        cc.request(
                            "POST",
                            f"http://127.0.0.1:{origin_port}/bp_target",
                            body=b'{"orig":true}',
                            headers={"Host": f"127.0.0.1:{origin_port}", "Content-Type": "application/json"},
                        )
                        rr = cc.getresponse()
                        bp_result["status"] = rr.status
                        bp_result["body"] = rr.read().decode("utf-8")
                    finally:
                        cc.close()

                t_cli = threading.Thread(target=_client_call, daemon=True)
                t_cli.start()

                pending = []
                for _ in range(40):
                    pending = mgr.list_pending_breakpoints()
                    if pending:
                        break
                    time.sleep(0.05)
                self.assertEqual(len(pending), 1, "Breakpoint did not pause in-flight request")
                bp = pending[0]
                self.assertEqual(bp["phase"], "request")
                edited_hdrs = dict(bp["headers"])
                edited_hdrs["X-BP-Edited"] = "patched_live"
                res_bp = mgr.resolve_breakpoint(bp["id"], action="continue", headers=edited_hdrs, body='{"patched":true}')
                self.assertTrue(res_bp.get("ok"))

                t_cli.join(timeout=5)
                self.assertEqual(bp_result.get("status"), 200)
                parsed_bp = json.loads(bp_result.get("body") or "{}")
                self.assertEqual(parsed_bp.get("bp_hdr"), "patched_live")
                self.assertEqual(parsed_bp.get("echo_body"), '{"patched":true}')
            finally:
                mgr.stop()
                origin.shutdown()
                origin.server_close()

    def test_24_proxypin_protocols_ccswitch_mcp_and_ui(self):
        """Verify SOCKS5/WS-frames/H3 in MuProxy, CC-Switch discovery parser, 14-tool MCP bridge, X509 hash, and collapsible UI + Toolbox."""
        mcp_dir = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy")
        if mcp_dir not in sys.path:
            sys.path.insert(0, mcp_dir)

        import drivers
        import mcp_bridge
        import mobile_scrcpy_gui as gui_mod
        import re_agent

        # 1. MuProxy v2 Go engine self-test (HTTPS MITM + Same-Port SOCKS5 + RFC6455 WS Frames + H3 Alt-Svc Downgrade)
        bin_path = drivers.find_muproxy_core()
        if not bin_path:
            self.skipTest("Go compiler & prebuilt muproxy-core not present in this environment")
        self.assertTrue(os.path.isfile(bin_path), "muproxy-core binary missing")
        st_proc = subprocess.run([bin_path, "--self-test"], capture_output=True, text=True, timeout=30)
        self.assertEqual(st_proc.returncode, 0, f"muproxy-core --self-test failed: {st_proc.stderr}")
        st_json = json.loads(st_proc.stdout.strip())
        self.assertTrue(st_json.get("ok"))
        self.assertEqual(st_json.get("socks5_mitm"), "pass")
        self.assertEqual(st_json.get("ws_frames"), "pass")
        self.assertEqual(st_json.get("h3_downgraded") or st_json.get("h3_downgrade"), "pass")

        # 2. Pure-Python / OpenSSL Android System CA subject_hash_old parity
        ca_pem = drivers.ensure_muproxy_ca_cert()
        self.assertTrue(ca_pem and os.path.isfile(ca_pem))
        h_val = drivers.compute_x509_subject_hash_old(ca_pem)
        self.assertRegex(h_val, r"^[0-9a-f]{8}$")
        if shutil.which("openssl"):
            ossl = subprocess.run(
                ["openssl", "x509", "-inform", "PEM", "-subject_hash_old", "-noout", "-in", ca_pem],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if ossl.returncode == 0 and ossl.stdout.strip():
                self.assertEqual(h_val, ossl.stdout.strip().splitlines()[0].strip())

        # 3. CC-Switch / Codex TOML + OpenAI /v1/responses SSE parser
        sample_toml = '''
model_provider = "OpenAI"
model = "gpt-5.4"

[model_providers.OpenAI]
name = "OpenAI"
base_url = "https://relay.example.test/v1"
wire_api = "responses"
'''
        b_url, a_key, mod, w_api, _ = re_agent._extract_codex_profile_fields(
            sample_toml, {"OPENAI_API_KEY": "sk-dummy-unit-key"}
        )
        self.assertEqual(b_url, "https://relay.example.test/v1")
        self.assertEqual(a_key, "sk-dummy-unit-key")
        self.assertEqual(mod, "gpt-5.4")
        self.assertEqual(w_api, "responses")

        sse_sample = (
            'event: response.created\n'
            'data: {"type":"response.created","response":{"id":"r1"}}\n\n'
            'event: response.completed\n'
            'data: {"type":"response.completed","response":{"id":"r1","output":[{"type":"message","content":[{"type":"output_text","text":"OK"}]}]}}\n\n'
        )
        parsed_sse = re_agent._parse_sse_json_payload(sse_sample)
        self.assertIsInstance(parsed_sse, dict)
        self.assertEqual(parsed_sse["output"][0]["content"][0]["text"], "OK")

        # 4. Full-Stack 14-tool MCP Streamable HTTP Server & Dispatcher
        disp = mcp_bridge.MuScrcpyMcpDispatcher()
        srv = mcp_bridge.LiveMcpHttpServer(disp, port=0)
        srv_info = srv.start()
        try:
            self.assertTrue(srv_info["ok"])
            ok1, r_init = mcp_bridge._forward_to_live_gui(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, srv.port
            )
            ok2, r_tools = mcp_bridge._forward_to_live_gui(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, srv.port
            )
            ok3, r_px = mcp_bridge._forward_to_live_gui(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "muscrcpy_proxy_control", "arguments": {"action": "status"}},
                },
                srv.port,
            )
            self.assertTrue(ok1 and ok2 and ok3)
            self.assertEqual(r_init["result"]["serverInfo"]["name"], "muscrcpy-mcp")
            self.assertEqual(len(r_tools["result"]["tools"]), 14)
            px_payload = json.loads(r_px["result"]["content"][0]["text"])
            self.assertTrue(px_payload["ok"])
        finally:
            srv.stop()

        # 5. Qt Collapsible Left Sidebar + Codec Toolbox + WS Frame Dissector Smoke Test
        if gui_mod.QT_BINDING is not None:
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
            app = gui_mod.QtWidgets.QApplication.instance() or gui_mod.QtWidgets.QApplication([])
            win = gui_mod.MobileScrcpyWindow(app_ref=app, skip_startup_timers=True)
            try:
                self.assertEqual(win.sidebar.width(), 192)
                win.action_toggle_sidebar_collapse(True, persist=False)
                self.assertEqual(win.sidebar.width(), 58)
                self.assertEqual(win.nav_devices.text(), "")
                win.action_toggle_sidebar_collapse(False, persist=False)
                self.assertEqual(win.sidebar.width(), 192)
                self.assertIn("设备管理", win.nav_devices.text())

                # Codec Toolbox checks
                win.switch_workspace_page(2)
                tb = win.toolbox_panel
                tb.edit_in.setPlainText("muyang=100%")
                tb.run_transform("b64_enc")
                self.assertEqual(tb.edit_out.toPlainText().strip(), "bXV5YW5nPTEwMCU=")
                tb._swap_io()
                tb.run_transform("b64_dec")
                self.assertEqual(tb.edit_out.toPlainText().strip(), "muyang=100%")
                tb.edit_hmac_key.setText("secret_k")
                tb.run_transform("hmac_sha256")
                self.assertIn("小写 Hex:", tb.edit_out.toPlainText())

                # Zero-residue physical capture log deletion (single-row delete + clear all)
                with tempfile.TemporaryDirectory() as cap_td:
                    f1_req = os.path.join(cap_td, "flow-001.req.http")
                    f1_resp = os.path.join(cap_td, "flow-001.resp.http")
                    f1_ws = os.path.join(cap_td, "flow-001.ws.jsonl")
                    f2_req = os.path.join(cap_td, "flow-002.req.http")
                    for fp in (f1_req, f1_resp, f1_ws, f2_req):
                        with open(fp, "w", encoding="utf-8") as fh:
                            fh.write("HTTP/1.1 200 OK\r\n\r\npayload")
                    rec1 = {"flow_id": "flow-001", "method": "WS", "host": "a.test", "full_path": "/ws", "status_code": 101, "raw_http_path": f1_req, "raw_resp_path": f1_resp, "ws_frames_path": f1_ws}
                    rec2 = {"flow_id": "flow-002", "method": "GET", "host": "b.test", "full_path": "/ping", "status_code": 200, "raw_http_path": f2_req}
                    idx_file = os.path.join(cap_td, "flows.jsonl")
                    with open(idx_file, "w", encoding="utf-8") as fh:
                        fh.write(json.dumps(rec1) + "\n" + json.dumps(rec2) + "\n")

                    win.mitm._capture_dir = cap_td
                    win.traffic_panel._last_capture_dir = cap_td
                    win.traffic_panel._poll_new_flows()
                    self.assertEqual(win.traffic_panel.table.rowCount(), 2)

                    # Delete row 0 -> f1_req, f1_resp, f1_ws physically deleted from disk, f2_req retained
                    win.traffic_panel.table.selectRow(0)
                    win.traffic_panel.action_delete_selected_flow()
                    self.assertFalse(os.path.exists(f1_req))
                    self.assertFalse(os.path.exists(f1_resp))
                    self.assertFalse(os.path.exists(f1_ws))
                    self.assertTrue(os.path.exists(f2_req))

                    # Clear all flows (trash button) -> f2_req & flows.jsonl physically deleted from disk!
                    win.traffic_panel.action_clear_flows()
                    self.assertFalse(os.path.exists(f2_req))
                    self.assertFalse(os.path.exists(idx_file))
            finally:
                win._reap_timer.stop()
                win.traffic_panel.shutdown()
                win.ai_panel.shutdown()
                win.mitm.stop()
                win.fleet.cleanup()
                win.close()
                win.deleteLater()

    def test_25_ai_header_priority_diff_and_failover(self):
        muscrcpy_dir = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy")
        if muscrcpy_dir not in sys.path:
            sys.path.insert(0, muscrcpy_dir)
        import re_agent
        import traffic_ui

        # 1. Verify format_flow_for_ai_prompt prioritizes signature/trace/custom headers and preserves >19 headers
        hdrs_a = {f"Header-Generic-{i:02d}": f"val{i}" for i in range(16)}
        hdrs_a.update(
            {
                "Add-To-Queue-Millis": "1797606652500",
                "Data4-Sent-Millis": "1797606652501",
                "User-C": "5aS05p2h",
                "User-D": "Nkyv4uuFZaF5WGc9ZLBDcg==",
                "X-Nr-Trace-Id": "1797606652501_11111111_Yzhi",
                "X-Nr-Sign": "0123456789abcdef0123456789abcdef",
            }
        )
        flow_a = {
            "flow_id": "flow-000101",
            "method": "GET",
            "url": "https://gw.m.163.com/nc/api/v2/article/preload/DOC1/full",
            "host": "gw.m.163.com",
            "status_code": 200,
            "duration_ms": 88,
            "proto": "HTTP/2.0",
        }
        ai_prompt = traffic_ui.format_flow_for_ai_prompt(flow_a, {"request_headers": hdrs_a})
        self.assertIn("共 22 项", ai_prompt)
        self.assertIn("X-Nr-Sign: 0123456789abcdef0123456789abcdef", ai_prompt)
        self.assertIn("X-Nr-Trace-Id: 1797606652501_11111111_Yzhi", ai_prompt)
        self.assertIn("HTTP/2.0", ai_prompt)
        # High-priority sign header must appear ahead of generic headers
        self.assertLess(ai_prompt.index("X-Nr-Sign:"), ai_prompt.index("Header-Generic-00:"))

        # 2. Verify REToolbox.traffic_inspect + traffic_diff retain all 22 headers (including .http fallback)
        with tempfile.TemporaryDirectory() as sess_td:
            cap_dir = os.path.join(sess_td, "capture")
            os.makedirs(cap_dir, exist_ok=True)
            raw_b_path = os.path.join(cap_dir, "flow-000102.http")
            hdrs_b = dict(hdrs_a)
            hdrs_b["Add-To-Queue-Millis"] = "1797606659990"
            hdrs_b["Data4-Sent-Millis"] = "1797606659991"
            hdrs_b["X-Nr-Trace-Id"] = "1797606659991_22222222_Yzhi"
            hdrs_b["X-Nr-Sign"] = "fedcba9876543210fedcba9876543210"
            raw_lines = ["GET https://gw.m.163.com/nc/api/v2/article/preload/DOC2/full HTTP/1.1"] + [
                f"{k}: {v}" for k, v in hdrs_b.items()
            ]
            with open(raw_b_path, "w", encoding="utf-8") as fh:
                fh.write("\r\n".join(raw_lines) + "\r\n\r\n")

            rec_a = {**flow_a, "request_headers": hdrs_a}
            rec_b = {
                "flow_id": "flow-000102",
                "method": "GET",
                "url": "https://gw.m.163.com/nc/api/v2/article/preload/DOC2/full",
                "host": "gw.m.163.com",
                "status_code": 200,
                "raw_http_path": raw_b_path,  # No inline request_headers -> tests .http fallback
            }
            with open(os.path.join(cap_dir, "flows.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps(rec_a) + "\n" + json.dumps(rec_b) + "\n")

            tb = re_agent.REToolbox(fleet_mgr=None, get_device_fn=lambda: None, session_dir=sess_td, emit_fn=lambda _e: None)
            try:
                insp = tb.execute("traffic_inspect", {"host": "gw.m.163.com"})
                self.assertTrue(insp["ok"])
                self.assertEqual(insp["matched_count"], 2)
                for item in insp["items"]:
                    self.assertEqual(len(item["headers"]), 22)
                    self.assertIn("X-Nr-Trace-Id", item["headers"])
                    self.assertIn("X-Nr-Sign", item["headers"])

                diff = tb.execute("traffic_diff", {"index_a": 0, "index_b": 1})
                self.assertTrue(diff["ok"])
                changed_names = {c["field"] for c in diff["changing_fields"]}
                static_names = {s["field"] for s in diff["static_fields"]}
                self.assertEqual(
                    changed_names,
                    {"header:Add-To-Queue-Millis", "header:Data4-Sent-Millis", "header:X-Nr-Trace-Id", "header:X-Nr-Sign"},
                )
                self.assertIn("header:User-C", static_names)
                self.assertIn("header:User-D", static_names)
                self.assertEqual(diff["static_field_count"], 18)
            finally:
                tb.cleanup()

        # 3. Verify transient gateway overload classifier
        self.assertTrue(re_agent.ReverseAgentSession._is_transient_gateway_error(RuntimeError("HTTP 503: system cpu overloaded")))
        self.assertFalse(re_agent.ReverseAgentSession._is_transient_gateway_error(RuntimeError("HTTP 401: invalid api key")))

    def test_26_streaming_thinking_effort_markdown_and_composer(self):
        muscrcpy_dir = os.path.join(REPO_ROOT, "mcp_servers", "MuScrcpy")
        if muscrcpy_dir not in sys.path:
            sys.path.insert(0, muscrcpy_dir)
        import ai_workbench_ui
        import fleet
        import re_agent

        # 1. Reasoning effort normalization & profile update persistence
        self.assertEqual(re_agent.normalize_reasoning_effort("max"), "xhigh")
        self.assertEqual(re_agent.normalize_reasoning_effort("none"), "off")
        self.assertEqual(re_agent.get_reasoning_effort_label("xhigh"), "超高")
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "ai_store.json")
            re_agent.save_ai_store(
                {
                    "version": 2,
                    "active_id": "p1",
                    "providers": [{"id": "p1", "name": "Claude Test", "provider": "anthropic", "api_key": "k", "model": "claude-sonnet-4-6"}],
                },
                path=cfg_p,
            )
            updated = re_agent.update_active_model_or_effort(
                model="claude-opus-4-8",
                reasoning_effort="low",
                available_models=["claude-opus-4-8", "claude-sonnet-4-6"],
                path=cfg_p,
            )
            self.assertEqual(updated["model"], "claude-opus-4-8")
            self.assertEqual(updated["reasoning_effort"], "low")
            cands = re_agent.get_candidate_models_for_profile(updated)
            self.assertEqual(cands[0], "claude-opus-4-8")
            self.assertIn("claude-sonnet-4-6", cands)

        # 2. Streaming <think> splitter across fragmented chunk boundaries
        events = []
        flt = re_agent._ThinkStreamFilter(lambda kind, d: events.append((kind, d)))
        for ch in ("<thi", "nk>推演 AES", " 分组长度</th", "ink>\n最终结论：**AES-GCM**"):
            flt.feed(ch)
        flt.flush()
        self.assertEqual("".join(flt.thinking_parts), "推演 AES 分组长度")
        self.assertEqual("".join(flt.text_parts), "最终结论：**AES-GCM**")

        # 3. GFM Markdown -> Qt HTML renderer (tables, fenced code blocks, C++/ObjC <NSString *> escaping)
        sample_md = (
            "### 协议分析\n\n"
            "类型 `NSArray<NSString *>` 安全转义：\n\n"
            "| 字段 | 结论 |\n"
            "|---|---|\n"
            "| `User-C` | **头条** |\n\n"
            "```python\nimport base64\nprint(base64.b64decode('5aS05p2h'))\n```"
        )
        rendered = ai_workbench_ui.markdown_to_qt_html(sample_md, is_dark=True)
        self.assertIn("<table", rendered)
        self.assertIn("NSArray&lt;NSString *&gt;", rendered)
        self.assertIn("<b>头条</b>", rendered)
        self.assertIn("PYTHON", rendered)

        # 4. Offscreen Qt Composer Model/Effort Pills + Thinking Accordion Auto-Collapse
        if ai_workbench_ui.QT_BINDING is not None:
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
            app = ai_workbench_ui.QtWidgets.QApplication.instance() or ai_workbench_ui.QtWidgets.QApplication([])
            fm = fleet.FleetManager()
            panel = ai_workbench_ui.AIWorkbenchPanel(fm)
            try:
                self.assertIn("思考:", panel.btn_effort_pill.text())
                panel._on_agent_event({"type": "turn_start", "model": "claude-opus-4-8", "effort": "high", "effort_label": "高"})
                panel._on_agent_event({"type": "thinking_delta", "delta": "先对比两条请求头差异..."})
                turn_card = panel._active_turn_card
                self.assertIsNotNone(turn_card)
                self.assertFalse(turn_card.thinking_widget.isHidden())
                self.assertTrue(turn_card.thinking_widget._expanded)
                panel._on_agent_event({"type": "text_delta", "delta": "## 结论\n动态头共 **3** 项。"})
                # Thinking block auto-collapses once answer starts streaming
                self.assertFalse(turn_card.thinking_widget._expanded)
                panel._on_agent_event({"type": "assistant", "text": "## 结论\n动态头共 **3** 项。", "thinking": "先对比两条请求头差异...", "streamed": True})
                self.assertNotIn("1/18", panel.lbl_status.text())
            finally:
                panel.shutdown()
                fm.cleanup()
                panel.close()
                panel.deleteLater()


if __name__ == "__main__":
    unittest.main(verbosity=2)
