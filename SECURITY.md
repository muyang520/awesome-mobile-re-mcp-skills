# Security Policy & Authorized Use Scope

## Supported Versions

| Version | Supported | Python Compatibility | Frida Compatibility |
| :--- | :---: | :--- | :--- |
| **2.3.x** | Yes | Python `3.8` – `3.13` (Windows / macOS / Linux) | Frida `16.x` & `17.x` |
| **2.2.x** | Superseded by `2.3.0` | Python `3.8` – `3.13` (Windows / macOS / Linux) | Frida `16.x` & `17.x` |
| **2.1.x** | Superseded by `2.2.0` | Python `3.8` – `3.13` (Windows / macOS / Linux) | Frida `16.x` & `17.x` |
| **2.0.x** | Superseded by `2.1.0` | Python `3.8+` | Frida `16.x` & `17.x` |
| **< 2.0** | No | — | — |

## Reporting a Vulnerability in Bundled Scripts

All Python triage parsers (`apk_packer_detector.py`, `elf_so_triage.py`, `macho_ipa_triage.py`, `engine_artifact_triage.py`, `http_packet_differ.py`) are designed to safely inspect untrusted binary headers **statically without executing target code** and without extracting archives to disk (protecting against Zip-Slip path traversal).

If you discover a security flaw in any bundled script (such as denial-of-service via crafted ELF/Mach-O/ZIP headers, command injection in `install.py`, or unsafe MCP configuration defaults):

1. Please open a GitHub Security Advisory on `https://github.com/muyang520/awesome-mobile-re-mcp-skills/security/advisories/new` (or contact the maintainer via GitHub `@muyang520`) rather than posting exploit details in a public issue.
2. Include a minimal reproducer (synthetic header bytes or command invocation) and affected OS/Python version.

## Authorized Security Research Policy

This repository strictly prohibits:
- Malicious exploits targeting specific commercial apps, pirated software cracks, or unauthorized credential/data harvesting scripts;
- Prompts or payloads intended to bypass AI model safety controls (LLM jailbreaks).

Pull requests violating this scope will be closed immediately.
