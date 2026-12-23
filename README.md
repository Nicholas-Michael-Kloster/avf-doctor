# `avf-doctor`

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20stdlib%20only-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

**Zero-dependency Android 16 Linux Terminal (AVF) & 16 KiB ARM64 ELF/APK Hardening Auditor.**

`avf-doctor` is a single-command, strictly read-only, pure Python 3.10+ standard-library auditor built to inspect **Android 16's Android Virtualization Framework (AVF)** Debian Linux Terminal environment, **ARM64 / Android 16 16 KiB page-size (`PT_LOAD p_align >= 0x4000`)** ELF & APK native libraries, **VirtIO device topology**, and optional **ADB host posture**, with deterministic **SHA-384 Merkle receipts** and **OASIS SARIF 2.1.0** export for GitHub Code Scanning.

---

## Why `avf-doctor` Exists (Real Pixel 7 Android 16 AVF Findings)

While auditing a real **Google Pixel 7 (Tensor G2, Android 16 AVF Debian 13 `trixie` Linux Terminal VM)** with the [ABL∀TION](https://github.com/Nicholas-Michael-Kloster/ablation) defensive audit stack, we kept running into concrete, undocumented engineering and security gotchas that no lightweight standalone CLI checked out of the box:

1. **Non-PIE / Partial-RELRO AVF Guest Binaries**: Official AVF terminal plumbing shipped `/usr/local/bin/ttyd` compiled as fixed-address `ET_EXEC` (`PIE=False`, `RELRO=partial`, no stack canary, `PAC=False`), `/usr/local/bin/sommelier` without stack canaries or BTI/PAC, and `/usr/bin/linux_vm_manager` unstripped with `.debug_info`.
2. **Android 16 `16 KiB` Page-Size Readiness**: Android 16 enforces `16 KiB` (`0x4000`) `PT_LOAD` alignment on ARM64 native ELF binaries and `ZIP_STORED` native `.so` payloads inside APKs (`zipalign -P 16`). `avf-doctor` verifies both ELF `PT_LOAD p_align >= 0x4000`, `.note.android.pad_segment`, and APK ZIP payload alignment in one offline pass.
3. **VirtIO & `virtiofs` `/mnt/shared` UID-Boundary (`EOPNOTSUPP`) Trap**: Android 16's Linux Terminal exposes 15 VirtIO devices (`virtio-gpu`, `virtio-console` ×3, `virtio-blk` ×2, `virtio-rng`, `virtio-input` ×4, `virtio-net`, `virtio-vsock`, `virtiofs`, `virtio-snd`). The host `virtiofs` mount at `/mnt/shared` enforces host UID boundaries where guest `root` operations fail with `EOPNOTSUPP`/`EACCES`.
4. **Leftover Cloud-Init `NOPASSWD: ALL` Sudoers & Debian 13 `!*` Shadow Hygiene**: Cloud-init leaves passwordless sudo rules for default accounts like `debian`, while naïve rootfs scanners throw false positives on Debian 13's standard locked `!*` shadow fields and duplicate merged-`/usr` (`/lib/systemd` → `/usr/lib/systemd`) autostart units.
5. **Process Hygiene**: Long-lived PAM/session `sleep 1d` leaks and unreaped zombie processes accumulate silently inside mobile Linux VMs.

---

## Architecture

```mermaid
flowchart LR
    CLI["avf-doctor CLI (scan | elf | apk | virtio | adb)"]
    ELF["elf_audit.py (ELF64/32 PIE, RELRO, NX, Canary, BTI/PAC, 16 KiB PT_LOAD, Entropy)"]
    APK["apk_audit.py (Zip-Slip Safe ZIP, APK Sig v1/v2/v3/v3.1, 16 KiB ZIP+ELF)"]
    PROBE["avf_probe.py (CPU Clusters, VirtIO Modalias, virtiofs, Sudoers, !* Shadow, Systemd, /proc, ADB)"]
    RPT["report.py (Terminal, Canonical JSON + SHA-384 Merkle Receipt, Markdown, SARIF 2.1.0)"]

    CLI --> ELF
    CLI --> APK --> ELF
    CLI --> PROBE --> ELF
    ELF --> RPT
    APK --> RPT
    PROBE --> RPT
```

---

## Quickstart

Requires **Python 3.10+** only (**zero pip dependencies**).

```bash
# Run directly from a cloned repo (no install required)
python3 -m avf_doctor scan

# Or install the `avf-doctor` console script locally
pip install --no-build-isolation --no-deps .

# Audit the local AVF Linux Terminal VM (human-readable)
avf-doctor scan

# Emit canonical JSON with SHA-384 Merkle receipt
avf-doctor scan --json

# Audit specific ARM64 / x86_64 ELF binaries for hardening & 16 KiB readiness
avf-doctor elf /usr/local/bin/ttyd /usr/local/bin/sommelier

# Audit an Android APK (signing v1/v2/v3/v3.1 + all lib/*/*.so + 16 KiB alignment)
avf-doctor apk app-release.apk --sarif apk.sarif --md apk-audit.md

# Decode VirtIO device topology & virtiofs mounts
avf-doctor virtio

# Optional: Read-only Android host posture over ADB
avf-doctor adb
```

---

## CLI Reference

| Command | Description | Key Flags |
|---|---|---|
| `avf-doctor scan` | Full read-only AVF Linux guest audit (CPU clusters, VirtIO, `virtiofs`, sudoers, `!*`-aware shadow, deduplicated systemd autostart, zombie/PAM `sleep 1d` hygiene, guest ELF hardening) | `--root`, `--sysfs`, `--proc`, `--bin-dir`, `--json`, `--sarif`, `--md`, `--fail-on`, `--no-color` |
| `avf-doctor elf <path...>` | Pure-stdlib ELF64/32 hardening & Android 16 16 KiB `PT_LOAD` auditor (accepts files or directories; safely skips scripts) | `--json`, `--sarif`, `--md`, `--fail-on`, `--no-color` |
| `avf-doctor apk <apk...>` | Zip-slip-safe APK Signing Block (`v1`/`v2`/`v3`/`v3.1`) + `lib/*/*.so` ELF & 16 KiB ZIP-offset alignment auditor | `--json`, `--sarif`, `--md`, `--fail-on`, `--no-color` |
| `avf-doctor virtio` | Decodes `/sys/bus/virtio/devices/*/modalias`, bound kernel drivers, and `/proc/self/mountinfo` `virtiofs` advisories | `--sysfs`, `--proc`, `--json`, `--sarif`, `--md`, `--no-color` |
| `avf-doctor adb` | Strictly read-only Android host posture check (`getprop`, `getenforce`, `getconf PAGESIZE`, verified boot) | `--serial`, `--json`, `--sarif`, `--md`, `--fail-on`, `--no-color` |

Exit codes:
- `0`: Audit completed cleanly (or below `--fail-on` threshold).
- `2`: At least one finding met or exceeded `--fail-on <CRITICAL|HIGH|MEDIUM|LOW>`.

---

## Example Output (Pixel 7 Android 16 AVF VM)

```text
═══ avf-doctor v0.1.0 (avf-scan) ═══
OS      : Debian GNU/Linux 13 (trixie) | Kernel: 6.12.93-android16-...-4k (aarch64)
CPU     : 8 cores [4x Cortex-A55, 2x Cortex-A78, 2x Cortex-X1] | PageSize: 4096 B
VirtIO  : 15 devices | AVF guest=True | Systemd autostart=85

ELF Hardening & 16 KiB Alignment:
  [B: 89] /usr/bin/linux_vm_manager (AArch64) | PIE RELRO=full NX=Y Canary=Y BTI=N PAC=N 16K-OK
  [B: 80] /usr/local/bin/sommelier (AArch64) | PIE RELRO=full NX=Y Canary=N BTI=N PAC=N 16K-OK
  [F: 51] /usr/local/bin/ttyd (AArch64) | NO-PIE RELRO=partial NX=Y Canary=N BTI=Y PAC=N 16K-OK

Findings:
  [INFO]   AVF-VM-001  /mnt/shared: VirtioFS host share mounted at /mnt/shared (source=android)
  [HIGH]   AVF-VM-002  /etc/sudoers.d/90-cloud-init-users: Leftover cloud-init account 'debian' has NOPASSWD: ALL sudo
  [HIGH]   AVF-ELF-001 /usr/local/bin/ttyd: Non-PIE ELF executable (ET_EXEC)
  [MEDIUM] AVF-ELF-002 /usr/local/bin/ttyd: Partial RELRO (missing BIND_NOW)

SHA-384 Merkle Receipt: 5865d53323e71f21a831b4b6e87cb121e57fad4bccfd4290ad305437caa53c3402047c0ca81028ace0887ed546a921ce
```

---

## GitHub Actions & SARIF 2.1.0 Code Scanning

Gate Android 16 `16 KiB` readiness and native ELF hardening directly in CI with zero third-party installs:

```yaml
- name: Audit APK native hardening & 16 KiB readiness
  run: |
    python3 -m avf_doctor apk app/build/outputs/apk/release/app-release.apk \
      --sarif avf-doctor.sarif \
      --md avf-doctor-report.md \
      --fail-on HIGH

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: avf-doctor.sarif
```

---

## Companion Projects

- **[ABL∀TION](https://github.com/Nicholas-Michael-Kloster/ablation)**: Full-spectrum defensive reverse-engineering and mobile/embedded audit platform that surfaced these empirical Pixel 7 AVF findings.
- **[ablation-edge](https://github.com/Nicholas-Michael-Kloster/ablation-edge)**: Zero-server, 100% offline browser & mobile PWA for binary/APK/IPA triage.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License. Copyright (c) 2026 Nicholas Michael Kloster. See [LICENSE](LICENSE).
