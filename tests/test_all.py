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
        for js in js_files + [os.path.join(REPO_ROOT, "mcp_servers", "ios_re_mcp", "frida_ui_agent.js")]:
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
            ui_agent = os.path.join(REPO_ROOT, "mcp_servers", "ios_re_mcp", "frida_ui_agent.js")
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
        server_path = os.path.join(REPO_ROOT, "mcp_servers", "ios_re_mcp", "server.py")
        drivers_path = os.path.join(REPO_ROOT, "mcp_servers", "ios_re_mcp", "drivers.py")
        addon_path = os.path.join(REPO_ROOT, "mcp_servers", "ios_re_mcp", "mitm_capture_addon.py")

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
            server_path = os.path.join(REPO_ROOT, "mcp_servers", "ios_re_mcp", "server.py")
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

        mcp_dir = os.path.join(REPO_ROOT, "mcp_servers", "ios_re_mcp")
        scrcpy_dir = os.path.join(mcp_dir, "ios_scrcpy")
        for rel in (
            "live_viewer.py",
            "ios_scrcpy.py",
            os.path.join("ios_scrcpy", "IosScrcpy.m"),
            os.path.join("ios_scrcpy", "Info.plist"),
            os.path.join("ios_scrcpy", "build.sh"),
            os.path.join("ios_scrcpy_native", "CMakeLists.txt"),
            os.path.join("ios_scrcpy_native", "build.sh"),
            os.path.join("ios_scrcpy_native", "build.ps1"),
            os.path.join("ios_scrcpy_native", "README.md"),
            os.path.join("ios_scrcpy_native", "src", "main.c"),
            os.path.join("ios_scrcpy_native", "src", "net.h"),
            os.path.join("ios_scrcpy_native", "src", "net.c"),
            os.path.join("ios_scrcpy_native", "src", "video.h"),
            os.path.join("ios_scrcpy_native", "src", "video.c"),
            os.path.join("ios_scrcpy_native", "src", "input_queue.h"),
            os.path.join("ios_scrcpy_native", "src", "input_queue.c"),
        ):
            self.assertTrue(os.path.isfile(os.path.join(mcp_dir, rel)), f"Missing mirror artifact: {rel}")

        with open(os.path.join(scrcpy_dir, "Info.plist"), "rb") as pf:
            plist_obj = plistlib.load(pf)
        self.assertEqual(plist_obj.get("CFBundleIdentifier"), "com.muyang.iosscrcpy")
        self.assertTrue(bool(plist_obj.get("NSCameraUsageDescription")))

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

            # 2. Verify ios_scrcpy.py argument builder and (on macOS) compiled native self-test
            sc_spec = importlib.util.spec_from_file_location(
                "ios_scrcpy_under_test", os.path.join(mcp_dir, "ios_scrcpy.py")
            )
            sc_mod = importlib.util.module_from_spec(sc_spec)
            sc_spec.loader.exec_module(sc_mod)

            built_args = sc_mod.build_app_args(
                agent_url=agent_url,
                device_name="iPhone13P",
                mode="usb60",
                always_on_top=True,
                invert_scroll=True,
                max_height=760,
            )
            self.assertEqual(
                built_args,
                [
                    "--agent-url",
                    agent_url,
                    "--mode",
                    "usb60",
                    "--max-height",
                    "760",
                    "--device-name",
                    "iPhone13P",
                    "--always-on-top",
                    "--invert-scroll",
                ],
            )

            if platform.system() == "Darwin" and shutil.which("clang"):
                proc = subprocess.run(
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
                self.assertEqual(proc.returncode, 0, f"ios_scrcpy --check failed: {proc.stdout}\n{proc.stderr}")
                check_res = json.loads(proc.stdout)
                self.assertTrue(check_res.get("ok"))
                self.assertEqual(check_res.get("coord_math"), "pass")
                self.assertEqual(check_res.get("rotation_math"), "pass")
                self.assertEqual(check_res.get("keyboard_ime"), "enabled")
                self.assertEqual(check_res.get("h264_native_decoder"), "AVSampleBufferDisplayLayer")
                self.assertTrue(check_res.get("agent_ok"))
                self.assertEqual(check_res.get("agent_version"), "1.2.0")

            # 3. Verify cross-platform native C11+SDL2+FFmpeg binary (--engine native --check) when built/buildable
            if sc_mod.find_native_binary():
                nproc = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(mcp_dir, "ios_scrcpy.py"),
                        "--engine",
                        "native",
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
                self.assertEqual(nproc.returncode, 0, f"ios_scrcpy --engine native --check failed: {nproc.stdout}\n{nproc.stderr}")
                nres = json.loads(nproc.stdout)
                self.assertTrue(nres.get("ok"))
                self.assertEqual(nres.get("engine"), "sdl2_ffmpeg")
                self.assertTrue(nres.get("ffmpeg_h264"))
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

        mcp_dir = os.path.join(REPO_ROOT, "mcp_servers", "ios_re_mcp")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
