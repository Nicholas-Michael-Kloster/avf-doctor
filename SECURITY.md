# Security Policy

## Scope & Defensive Posture

`avf-doctor` is a **strictly defensive, read-only** security auditing and diagnostics tool for Android Virtualization Framework (AVF) Linux VMs, ARM64 ELF binaries, Android APKs, and optional read-only `adb` host inspection.

- It **never** modifies system files, binaries, `/etc/sudoers`, `/etc/shadow`, systemd units, or Android device state.
- It **never** extracts ZIP/APK entries to disk (all archive analysis happens via bounded in-memory reads with zip-slip path validation).
- It has **zero third-party runtime dependencies** (Python 3.10+ standard library only) and makes **zero network requests**.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability (for example, a parser panic/DoS on crafted ELF/APK inputs, zip-slip handling flaw, or command injection edge case), please report it privately via GitHub Security Advisories on this repository rather than opening a public issue.

Please include:
- A concise description of the issue and affected module
- A minimal synthetic reproducer (no proprietary or sensitive binaries)
- Your Python version and OS/architecture

We aim to acknowledge reports within 72 hours and ship a tested fix promptly.
