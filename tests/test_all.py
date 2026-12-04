#!/usr/bin/env python3
"""Production-Grade Test & Regression Suite for Awesome Mobile RE MCP & Skills v2.2.0.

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
        self.assertEqual(lock["servers"]["radare2"]["requires"]["radare2"], ">=6.2.6")
        self.assertEqual(lock["servers"]["cyberchef"]["requires"]["node"], ">=24.0.0,<27.0.0")

        # Enforce <= 5 servers on all scenario profiles (excluding 'full' reference dictionary)
        for prof in ("android-re", "ios-re", "android-auto-re", "ios-auto-re", "so-ollvm-crypto"):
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
            ("so-ollvm-crypto", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.so-ollvm-crypto.json")),
            ("full", "claude", os.path.join(REPO_ROOT, "configs", "mcp_config.full.json")),
            ("android-re", "vscode", os.path.join(REPO_ROOT, "configs", "vscode", "mcp.android-re.json")),
            ("android-auto-re", "vscode", os.path.join(REPO_ROOT, "configs", "vscode", "mcp.android-auto-re.json")),
            ("ios-auto-re", "vscode", os.path.join(REPO_ROOT, "configs", "vscode", "mcp.ios-auto-re.json")),
            ("android-re", "codex", os.path.join(REPO_ROOT, "configs", "codex", "config.android-re.toml")),
            ("android-auto-re", "codex", os.path.join(REPO_ROOT, "configs", "codex", "config.android-auto-re.toml")),
            ("ios-auto-re", "codex", os.path.join(REPO_ROOT, "configs", "codex", "config.ios-auto-re.toml")),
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
        for js in js_files:
            src = read_text(js)
            for bad in banned_frida16:
                self.assertNotIn(bad, src, f"Removed/deprecated Frida 17 API {bad} in {js}")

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

            const fakeMethod = { implementation: fakePtr(0x104000300) };
            const fakeObjCClass = {
              $ownMethods: ['- signWithParams:'],
              '- signWithParams:': fakeMethod,
              '- dataTaskWithRequest:completionHandler:': fakeMethod,
              '- dataTaskWithRequest:': fakeMethod,
              '- uploadTaskWithRequest:fromData:completionHandler:': fakeMethod,
              '- setValue:forHTTPHeaderField:': fakeMethod,
              '- evaluateServerTrust:forDomain:': fakeMethod,
              '- fileExistsAtPath:': fakeMethod,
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
                findModuleByName: () => fakeMod,
                getModuleByName: () => fakeMod,
                findModuleByAddress: () => fakeMod,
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
            }
            if (isDarwin && file.includes('frida17_ios_anti_detect')) {
              if (ex.getMode() !== 'probe' || ex.setMode('bypass') !== 'bypass') throw new Error('mode toggle failed');
              if (hookedCount < 5) throw new Error('Expected iOS anti-detect hooks to install');
            }
            if (isDarwin && file.includes('frida17_ios_crypto_tracer') && hookedCount < 5) {
              throw new Error('Expected iOS crypto tracer hooks to install');
            }
            if (isDarwin && file.includes('frida17_ios_network_and_pinning') && hookedCount < 4) {
              throw new Error('Expected iOS network/pinning hooks to install');
            }
            """
            for js in js_files:
                chk = subprocess.run([node_bin, "--check", js], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stderr)
                for plat in ("linux", "darwin"):
                    run = subprocess.run([node_bin, "-e", harness, js, plat], capture_output=True, text=True)
                    self.assertEqual(run.returncode, 0, f"V8 mock execution failed for {js} ({plat}): {run.stderr}")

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
