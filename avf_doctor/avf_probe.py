"""Read-only Android 16 AVF / Linux VM environment & optional ADB host auditor."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from .elf_audit import audit_elf_file

# VirtIO 1.2 device type IDs
VIRTIO_DEVICE_TYPES: dict[int, tuple[str, str]] = {
    0x0001: ("virtio-net", "Network Card"),
    0x0002: ("virtio-blk", "Block Device"),
    0x0003: ("virtio-console", "Console"),
    0x0004: ("virtio-rng", "Entropy RNG"),
    0x0005: ("virtio-balloon", "Memory Balloon"),
    0x0006: ("virtio-iomem", "ioMemory"),
    0x0007: ("virtio-rpmsg", "RPMSG"),
    0x0008: ("virtio-scsi", "SCSI Host"),
    0x0009: ("virtio-9p", "9P Transport"),
    0x000A: ("virtio-rproc-serial", "RPROC Serial"),
    0x000B: ("virtio-caif", "CAIF"),
    0x0010: ("virtio-gpu", "GPU Device"),
    0x0011: ("virtio-clock", "Clock"),
    0x0012: ("virtio-input", "Input Device"),
    0x0013: ("virtio-vsock", "VSOCK Transport"),
    0x0014: ("virtio-crypto", "Crypto Device"),
    0x0018: ("virtio-mem", "Memory Device"),
    0x0019: ("virtio-snd", "Sound Device"),
    0x001A: ("virtiofs", "VirtioFS Shared Filesystem"),
    0x001B: ("virtio-pmem", "Persistent Memory"),
    0x001D: ("virtio-rpmb", "RPMB"),
    0x001F: ("virtio-i2c", "I2C Adapter"),
    0x0022: ("virtio-gpio", "GPIO"),
    0x0023: ("virtio-watchdog", "Watchdog"),
}

ARM_IMPLEMENTERS: dict[str, str] = {
    "0x41": "ARM",
    "0x42": "Broadcom",
    "0x43": "Cavium",
    "0x48": "HiSilicon",
    "0x4e": "NVIDIA",
    "0x51": "Qualcomm",
    "0x61": "Apple",
    "0xc0": "Ampere",
}

ARM_PART_NAMES: dict[str, str] = {
    "0xd03": "Cortex-A53",
    "0xd04": "Cortex-A35",
    "0xd05": "Cortex-A55",
    "0xd07": "Cortex-A57",
    "0xd08": "Cortex-A72",
    "0xd09": "Cortex-A73",
    "0xd0a": "Cortex-A75",
    "0xd0b": "Cortex-A76",
    "0xd0c": "Neoverse-N1",
    "0xd0d": "Cortex-A77",
    "0xd40": "Neoverse-V1",
    "0xd41": "Cortex-A78",
    "0xd44": "Cortex-X1",
    "0xd46": "Cortex-A510",
    "0xd47": "Cortex-A710",
    "0xd48": "Cortex-X2",
    "0xd4b": "Cortex-A78C",
    "0xd4d": "Cortex-A715",
    "0xd4e": "Cortex-X3",
    "0xd80": "Cortex-A520",
    "0xd81": "Cortex-A720",
    "0xd82": "Cortex-X4",
}

CLOUD_INIT_DEFAULT_USERS = frozenset({"debian", "ubuntu", "vagrant", "ec2-user", "admin", "centos"})
MODALIAS_RE = re.compile(r"^virtio:d([0-9A-Fa-f]{8})v([0-9A-Fa-f]{8})$")
NOPASSWD_ALL_RE = re.compile(
    r"^\s*([A-Za-z0-9_.%@-]+)\s+ALL\s*=\s*\([^)]*\)\s*NOPASSWD\s*:\s*ALL\b"
    r"|^\s*([A-Za-z0-9_.%@-]+)\s+ALL\s*=\s*NOPASSWD\s*:\s*ALL\b"
)


def decode_virtio_modalias(modalias: str) -> dict[str, Any]:
    """Decode a Linux sysfs VirtIO modalias (`virtio:dXXXXXXXXvYYYYYYYY`)."""
    raw = modalias.strip()
    m = MODALIAS_RE.match(raw)
    if not m:
        return {
            "modalias": raw,
            "valid": False,
            "device_id": None,
            "device_id_hex": None,
            "vendor_id": None,
            "vendor_id_hex": None,
            "slug": "unknown",
            "label": "Unknown VirtIO Modalias",
        }
    dev_id = int(m.group(1), 16)
    vendor_id = int(m.group(2), 16)
    slug, label = VIRTIO_DEVICE_TYPES.get(dev_id, (f"virtio-0x{dev_id:x}", f"Unknown Device (0x{dev_id:x})"))
    return {
        "modalias": raw,
        "valid": True,
        "device_id": dev_id,
        "device_id_hex": f"0x{dev_id:04x}",
        "vendor_id": vendor_id,
        "vendor_id_hex": f"0x{vendor_id:04x}",
        "slug": slug,
        "label": label,
    }


def scan_virtio_devices(sysfs_dir: str | os.PathLike[str] = "/sys") -> dict[str, Any]:
    """Enumerate and decode VirtIO devices under `<sysfs>/bus/virtio/devices/*`."""
    devices_dir = Path(sysfs_dir) / "bus" / "virtio" / "devices"
    devices: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()

    if devices_dir.is_dir():
        def _sort_key(p: Path) -> tuple[int, str]:
            m = re.match(r"virtio(\d+)$", p.name)
            return (int(m.group(1)), p.name) if m else (999999, p.name)

        for dev_path in sorted(devices_dir.iterdir(), key=_sort_key):
            modalias_file = dev_path / "modalias"
            if not modalias_file.is_file():
                continue
            try:
                modalias = modalias_file.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                continue
            decoded = decode_virtio_modalias(modalias)
            driver_link = dev_path / "driver"
            driver_name = None
            if driver_link.is_symlink():
                try:
                    driver_name = os.path.basename(os.readlink(driver_link))
                except OSError:
                    driver_name = None
            entry = {
                "device": dev_path.name,
                "driver": driver_name,
                **decoded,
            }
            devices.append(entry)
            counts[decoded["slug"]] += 1

    slugs = set(counts.keys())
    avf_indicators = sorted(slugs & {"virtio-vsock", "virtiofs", "virtio-gpu", "virtio-console", "virtio-snd"})
    return {
        "device_count": len(devices),
        "summary_by_type": dict(sorted(counts.items())),
        "avf_indicators": avf_indicators,
        "likely_avf_guest": "virtio-vsock" in slugs and ("virtiofs" in slugs or "virtio-console" in slugs),
        "devices": devices,
    }


def parse_cpuinfo(proc_dir: str | os.PathLike[str] = "/proc") -> dict[str, Any]:
    """Parse `/proc/cpuinfo` to identify ARM64 big.LITTLE clusters and ISA features."""
    cpuinfo_path = Path(proc_dir) / "cpuinfo"
    if not cpuinfo_path.is_file():
        return {
            "core_count": 0,
            "clusters": [],
            "features": [],
            "arm64_security_isa": {"bti": False, "paca": False, "pacg": False, "mte": False},
        }
    try:
        text = cpuinfo_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {
            "core_count": 0,
            "clusters": [],
            "features": [],
            "arm64_security_isa": {"bti": False, "paca": False, "pacg": False, "mte": False},
        }

    blocks = [b.strip() for b in re.split(r"\n\s*\n", text.strip()) if b.strip()]
    cluster_counts: Counter[tuple[str, str]] = Counter()
    all_features: set[str] = set()
    core_count = 0

    for blk in blocks:
        kv: dict[str, str] = {}
        for line in blk.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kv[k.strip().lower()] = v.strip()
        if "processor" not in kv:
            continue
        core_count += 1
        impl = kv.get("cpu implementer", "").lower()
        part = kv.get("cpu part", "").lower()
        model = kv.get("model name", "")
        if impl or part:
            impl_name = ARM_IMPLEMENTERS.get(impl, impl or "unknown")
            part_name = ARM_PART_NAMES.get(part, part or "unknown")
            cluster_counts[(impl_name, part_name)] += 1
        elif model:
            cluster_counts[("x86/Other", model)] += 1

        feats = kv.get("features") or kv.get("flags") or ""
        for f in feats.split():
            all_features.add(f.lower())

    clusters = [
        {"implementer": impl, "core": core, "count": cnt}
        for (impl, core), cnt in sorted(cluster_counts.items(), key=lambda x: (-x[1], x[0][1]))
    ]
    sec_isa = {
        "bti": "bti" in all_features,
        "paca": "paca" in all_features,
        "pacg": "pacg" in all_features,
        "mte": "mte" in all_features,
    }
    return {
        "core_count": core_count,
        "clusters": clusters,
        "features": sorted(all_features),
        "arm64_security_isa": sec_isa,
    }


def scan_mountinfo_virtiofs(proc_dir: str | os.PathLike[str] = "/proc") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Detect virtiofs mounts in `/proc/self/mountinfo` and emit UID-boundary advisories."""
    mi_path = Path(proc_dir) / "self" / "mountinfo"
    mounts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    if not mi_path.is_file():
        return mounts, findings

    try:
        lines = mi_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return mounts, findings

    for line in lines:
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lparts = left.split()
        rparts = right.split()
        if len(lparts) < 6 or len(rparts) < 3:
            continue
        mount_point = lparts[4]
        mount_opts = lparts[5]
        fstype = rparts[0]
        source = rparts[1]
        if fstype == "virtiofs":
            mounts.append(
                {
                    "mount_point": mount_point,
                    "source": source,
                    "fstype": fstype,
                    "options": mount_opts,
                }
            )
            findings.append(
                {
                    "rule_id": "AVF-VM-001",
                    "severity": "INFO",
                    "category": "avf-virtiofs",
                    "target": mount_point,
                    "title": f"VirtioFS host share mounted at {mount_point} (source={source})",
                    "detail": (
                        f"Android AVF virtiofs share '{source}' at {mount_point} enforces host UID boundaries: "
                        "guest root operations on host-owned files may fail with EOPNOTSUPP/EACCES."
                    ),
                    "remediation": (
                        f"Perform host-share file operations under the mapped unprivileged guest user "
                        f"rather than root, and avoid relying on POSIX chmod/chown inside {mount_point}."
                    ),
                }
            )

    return mounts, findings


def audit_sudoers(root_dir: str | os.PathLike[str] = "/") -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read-only scan of `/etc/sudoers` and `/etc/sudoers.d/*` for NOPASSWD: ALL grants."""
    root = Path(root_dir)
    candidates: list[Path] = []
    main_sudoers = root / "etc" / "sudoers"
    if main_sudoers.is_file():
        candidates.append(main_sudoers)
    sudoers_d = root / "etc" / "sudoers.d"
    if sudoers_d.is_dir():
        try:
            for item in sorted(sudoers_d.iterdir()):
                if item.is_file() and item.name != "README" and not item.name.endswith("~") and "." not in item.name:
                    candidates.append(item)
        except OSError:
            pass

    grants: list[dict[str, Any]] = []
    skipped_unreadable: list[str] = []
    findings: list[dict[str, Any]] = []

    for fpath in candidates:
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            skipped_unreadable.append(str(fpath))
            continue
        for lineno, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = NOPASSWD_ALL_RE.match(stripped)
            if m:
                principal = m.group(1) or m.group(2) or "unknown"
                is_cloud_default = principal.lower() in CLOUD_INIT_DEFAULT_USERS
                grants.append(
                    {
                        "file": str(fpath),
                        "line": lineno,
                        "principal": principal,
                        "cloud_init_default": is_cloud_default,
                        "rule": stripped,
                    }
                )
                findings.append(
                    {
                        "rule_id": "AVF-VM-002",
                        "severity": "HIGH",
                        "category": "privilege-hygiene",
                        "target": f"{fpath}:{lineno}",
                        "title": (
                            f"Leftover cloud-init account '{principal}' has NOPASSWD: ALL sudo"
                            if is_cloud_default
                            else f"Passwordless sudo (NOPASSWD: ALL) granted to '{principal}'"
                        ),
                        "detail": f"Found unrestricted passwordless sudo rule in {fpath}:{lineno}: {stripped}",
                        "remediation": (
                            f"Remove unused cloud-init sudoer '{principal}' or scope NOPASSWD to explicit commands."
                            if is_cloud_default
                            else "Restrict sudoers to explicit commands or require authentication."
                        ),
                    }
                )

    return {
        "files_checked": len(candidates) - len(skipped_unreadable),
        "skipped_unreadable": skipped_unreadable,
        "nopasswd_all_grants": grants,
    }, findings


def is_locked_shadow_hash(pw_field: str) -> bool:
    """Return True for valid locked Linux/Debian 13 shadow hashes (`!`, `*`, `!*`, `*!`, `!!`, `!$...`)."""
    if pw_field in ("!", "*", "!*", "*!", "!!"):
        return True
    if pw_field.startswith("!") and len(pw_field) > 1:
        return True
    return False


def audit_shadow(root_dir: str | os.PathLike[str] = "/") -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read-only Debian 13 `!*`-aware `/etc/shadow` password hygiene check."""
    shadow_path = Path(root_dir) / "etc" / "shadow"
    if not shadow_path.exists():
        return {"checked": False, "reason": "No /etc/shadow found", "locked_accounts": 0, "active_accounts": 0}, []
    try:
        lines = shadow_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return {
            "checked": False,
            "reason": f"Unreadable ({exc.__class__.__name__}: run with read permission for shadow check)",
            "locked_accounts": 0,
            "active_accounts": 0,
        }, []

    locked = 0
    active = 0
    empty_pw_users: list[str] = []
    weak_hash_users: list[str] = []
    findings: list[dict[str, Any]] = []

    for line in lines:
        if not line or line.startswith("#") or ":" not in line:
            continue
        parts = line.split(":")
        if len(parts) < 2:
            continue
        user, pw = parts[0], parts[1]
        if pw == "":
            empty_pw_users.append(user)
            findings.append(
                {
                    "rule_id": "AVF-VM-003",
                    "severity": "CRITICAL",
                    "category": "auth-hygiene",
                    "target": str(shadow_path),
                    "title": f"Account '{user}' has an empty password in /etc/shadow",
                    "detail": f"Empty password hash field for account '{user}' permits passwordless login.",
                    "remediation": f"Lock the account with 'passwd -l {user}' or set a strong password.",
                }
            )
        elif is_locked_shadow_hash(pw):
            locked += 1
        elif pw.startswith(("$1$", "$2$")) or (not pw.startswith("$") and len(pw) == 13):
            active += 1
            weak_hash_users.append(user)
            findings.append(
                {
                    "rule_id": "AVF-VM-004",
                    "severity": "MEDIUM",
                    "category": "auth-hygiene",
                    "target": str(shadow_path),
                    "title": f"Account '{user}' uses legacy weak shadow hash",
                    "detail": f"Account '{user}' uses a deprecated MD5/DES shadow hash format.",
                    "remediation": "Re-hash password using yescrypt ($y$) or SHA-512 ($6$).",
                }
            )
        else:
            active += 1

    return {
        "checked": True,
        "locked_accounts": locked,
        "active_accounts": active,
        "empty_password_accounts": empty_pw_users,
        "weak_hash_accounts": weak_hash_users,
    }, findings


def scan_systemd_autostart(root_dir: str | os.PathLike[str] = "/") -> dict[str, Any]:
    """Scan systemd `.wants`/`.requires` autostart entries with merged-`/usr` deduplication."""
    root = Path(root_dir).resolve()
    search_bases = [
        root / "etc" / "systemd" / "system",
        root / "usr" / "lib" / "systemd" / "system",
        root / "lib" / "systemd" / "system",
    ]
    seen_base_dirs: set[Path] = set()
    seen_units: set[tuple[str, str]] = set()
    entries: list[dict[str, str]] = []
    deduplicated_count = 0

    for base in search_bases:
        if not base.is_dir():
            continue
        try:
            real_base = base.resolve()
        except OSError:
            real_base = base
        if real_base in seen_base_dirs:
            deduplicated_count += 1
            continue
        seen_base_dirs.add(real_base)

        try:
            children = sorted(base.iterdir())
        except OSError:
            continue

        for child in children:
            if not child.is_dir():
                continue
            if not (child.name.endswith(".wants") or child.name.endswith(".requires")):
                continue
            target_group = child.name
            try:
                unit_links = sorted(child.iterdir())
            except OSError:
                continue
            for link in unit_links:
                unit_name = link.name
                key = (target_group, unit_name)
                if key in seen_units:
                    deduplicated_count += 1
                    continue
                seen_units.add(key)
                target_path = ""
                if link.is_symlink():
                    try:
                        target_path = os.readlink(link)
                    except OSError:
                        target_path = ""
                entries.append(
                    {
                        "target": target_group,
                        "unit": unit_name,
                        "path": str(link),
                        "symlink_target": target_path,
                    }
                )

    return {
        "autostart_count": len(entries),
        "merged_usr_deduplicated": deduplicated_count,
        "entries": entries,
    }


def scan_process_hygiene(proc_dir: str | os.PathLike[str] = "/proc") -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read-only `/proc` scan for zombie processes and PAM `sleep 1d` session leaks."""
    proc = Path(proc_dir)
    zombies: list[dict[str, Any]] = []
    pam_sleep_leaks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    if not proc.is_dir():
        return {"zombies": [], "pam_sleep_leaks": []}, findings

    try:
        pid_dirs = [p for p in proc.iterdir() if p.name.isdigit() and p.is_dir()]
    except OSError:
        return {"zombies": [], "pam_sleep_leaks": []}, findings

    for pdir in pid_dirs:
        pid = int(pdir.name)
        try:
            stat_text = (pdir / "stat").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        rparen = stat_text.rfind(")")
        lparen = stat_text.find("(")
        if lparen < 0 or rparen <= lparen:
            continue
        comm = stat_text[lparen + 1 : rparen]
        rest = stat_text[rparen + 2 :].split()
        if len(rest) < 2:
            continue
        state = rest[0]
        ppid = int(rest[1]) if rest[1].isdigit() else 0

        if state == "Z":
            zombies.append({"pid": pid, "ppid": ppid, "comm": comm})
            continue

        if comm == "sleep":
            try:
                raw_cmd = (pdir / "cmdline").read_bytes()
            except OSError:
                continue
            argv = [a.decode("utf-8", errors="replace") for a in raw_cmd.split(b"\x00") if a]
            if len(argv) >= 2 and argv[1] in ("1d", "86400", "infinity"):
                pam_sleep_leaks.append({"pid": pid, "ppid": ppid, "cmdline": " ".join(argv)})

    if zombies:
        findings.append(
            {
                "rule_id": "AVF-VM-005",
                "severity": "MEDIUM",
                "category": "process-hygiene",
                "target": str(proc),
                "title": f"{len(zombies)} zombie process(es) detected",
                "detail": "Unreaped child processes: " + ", ".join(f"{z['comm']}(pid={z['pid']},ppid={z['ppid']})" for z in zombies[:6]),
                "remediation": "Inspect parent service/daemon reaping behavior or restart the leaking supervisor.",
            }
        )

    if pam_sleep_leaks:
        findings.append(
            {
                "rule_id": "AVF-VM-006",
                "severity": "LOW",
                "category": "process-hygiene",
                "target": str(proc),
                "title": f"{len(pam_sleep_leaks)} lingering 'sleep 1d/infinity' PAM/session process(es)",
                "detail": "Detected long-lived sleep holders: " + ", ".join(
                    f"pid={p['pid']}(ppid={p['ppid']} '{p['cmdline']}')" for p in pam_sleep_leaks[:6]
                ),
                "remediation": "Check login/PAM session hooks or background scripts spawning detached sleep timers.",
            }
        )

    return {"zombies": zombies, "pam_sleep_leaks": pam_sleep_leaks}, findings


def scan_guest_binaries(
    root_dir: str | os.PathLike[str] = "/",
    bin_dirs: list[str] | None = None,
    max_binaries: int = 64,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Audit custom guest ELF binaries (e.g. `/usr/local/bin/*`, `/usr/bin/linux_vm_manager`)."""
    root = Path(root_dir)
    candidates: list[Path] = []
    seen_real: set[Path] = set()

    if bin_dirs is not None:
        search_dirs = [Path(d) for d in bin_dirs]
    else:
        search_dirs = [root / "usr" / "local" / "bin"]
        extra_bins = [root / "usr" / "bin" / "linux_vm_manager"]
        for eb in extra_bins:
            if eb.is_file():
                candidates.append(eb)

    for bdir in search_dirs:
        if not bdir.is_dir():
            continue
        try:
            for item in sorted(bdir.iterdir()):
                if item.is_file():
                    candidates.append(item)
        except OSError:
            continue

    elf_reports: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for cpath in candidates:
        if len(elf_reports) >= max_binaries:
            break
        try:
            real_p = cpath.resolve()
        except OSError:
            real_p = cpath
        if real_p in seen_real:
            continue
        seen_real.add(real_p)

        # Quick magic peek to skip shell/Python scripts without reading large non-ELFs
        try:
            with cpath.open("rb") as fp:
                magic = fp.read(4)
        except OSError:
            continue
        if magic != b"\x7fELF":
            continue

        res = audit_elf_file(cpath)
        if res.get("is_elf"):
            elf_reports.append(res)
            findings.extend(res.get("findings", []))

    return elf_reports, findings


def scan_avf_environment(
    *,
    root_dir: str | os.PathLike[str] = "/",
    sysfs_dir: str | os.PathLike[str] = "/sys",
    proc_dir: str | os.PathLike[str] = "/proc",
    bin_dirs: list[str] | None = None,
) -> dict[str, Any]:
    """Run a full, strictly read-only AVF guest environment & binary hardening audit."""
    root = Path(root_dir)
    os_release: dict[str, str] = {}
    os_rel_path = root / "etc" / "os-release"
    if os_rel_path.is_file():
        try:
            for line in os_rel_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    os_release[k.strip()] = v.strip().strip('"')
        except OSError:
            pass

    cpu = parse_cpuinfo(proc_dir)
    virtio = scan_virtio_devices(sysfs_dir)
    virtiofs_mounts, mount_findings = scan_mountinfo_virtiofs(proc_dir)
    sudoers, sudo_findings = audit_sudoers(root)
    shadow, shadow_findings = audit_shadow(root)
    systemd = scan_systemd_autostart(root)
    proc_hygiene, proc_findings = scan_process_hygiene(proc_dir)
    elf_reports, elf_findings = scan_guest_binaries(root, bin_dirs=bin_dirs)

    findings = mount_findings + sudo_findings + shadow_findings + proc_findings + elf_findings

    uname = platform.uname()
    kernel_release = uname.release
    page_size = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096

    return {
        "scan_type": "avf-scan",
        "environment": {
            "system": uname.system,
            "machine": uname.machine,
            "kernel_release": kernel_release,
            "guest_page_size": page_size,
            "os_pretty_name": os_release.get("PRETTY_NAME", "Unknown Linux"),
            "os_version_codename": os_release.get("VERSION_CODENAME", ""),
            "is_android_kernel": "android" in kernel_release.lower(),
        },
        "cpu": cpu,
        "virtio": virtio,
        "virtiofs_mounts": virtiofs_mounts,
        "sudoers": sudoers,
        "shadow": shadow,
        "systemd": systemd,
        "process_hygiene": proc_hygiene,
        "binaries_audited": elf_reports,
        "findings": findings,
    }


def _run_adb(adb_bin: str, args: list[str], serial: str | None = None, timeout: int = 8) -> tuple[int, str, str]:
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def collect_adb_posture(
    serial: str | None = None,
    *,
    adb_bin: str = "adb",
    timeout: int = 8,
) -> dict[str, Any]:
    """Strictly read-only Android host security posture collector over ADB."""
    resolved = shutil.which(adb_bin)
    if not resolved:
        return {
            "scan_type": "adb-posture",
            "available": False,
            "reason": f"'{adb_bin}' executable not found in PATH",
            "devices": [],
            "host_posture": {},
            "findings": [],
        }

    try:
        rc, out, err = _run_adb(resolved, ["devices", "-l"], timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "scan_type": "adb-posture",
            "available": False,
            "reason": f"Failed to execute adb: {exc}",
            "devices": [],
            "host_posture": {},
            "findings": [],
        }

    devices: list[dict[str, str]] = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devices.append({"serial": parts[0], "state": parts[1], "info": " ".join(parts[2:])})

    online = [d for d in devices if d["state"] == "device"]
    if not online:
        return {
            "scan_type": "adb-posture",
            "available": True,
            "connected": False,
            "reason": err or "No authorized ADB device connected",
            "devices": devices,
            "host_posture": {},
            "findings": [],
        }

    target_serial = serial or online[0]["serial"]
    prop_keys = [
        "ro.product.model",
        "ro.product.device",
        "ro.build.version.release",
        "ro.build.version.security_patch",
        "ro.boot.verifiedbootstate",
        "ro.boot.vbmeta.device_state",
        "ro.debuggable",
        "ro.secure",
        "ro.product.cpu.abilist",
    ]
    props: dict[str, str] = {}
    for key in prop_keys:
        rc_p, val, _ = _run_adb(resolved, ["shell", "getprop", key], serial=target_serial, timeout=timeout)
        props[key] = val if rc_p == 0 else ""

    _, selinux, _ = _run_adb(resolved, ["shell", "getenforce"], serial=target_serial, timeout=timeout)
    _, pagesize_raw, _ = _run_adb(resolved, ["shell", "getconf", "PAGESIZE"], serial=target_serial, timeout=timeout)
    host_page_size = int(pagesize_raw) if pagesize_raw.isdigit() else None

    findings: list[dict[str, Any]] = []
    target_label = f"adb://{target_serial}"

    if selinux and selinux.lower() != "enforcing":
        findings.append(
            {
                "rule_id": "AVF-ADB-001",
                "severity": "HIGH",
                "category": "android-host",
                "target": target_label,
                "title": f"SELinux is not Enforcing (state={selinux})",
                "detail": f"Connected Android host reports SELinux mode '{selinux}'.",
                "remediation": "Ensure production devices run with SELinux Enforcing.",
            }
        )
    if props.get("ro.boot.vbmeta.device_state") == "unlocked":
        findings.append(
            {
                "rule_id": "AVF-ADB-002",
                "severity": "MEDIUM",
                "category": "android-host",
                "target": target_label,
                "title": "Bootloader unlocked (vbmeta device_state=unlocked)",
                "detail": "Android Verified Boot reports an unlocked bootloader.",
                "remediation": "Acceptable for development devices; re-lock bootloader for production security.",
            }
        )
    if props.get("ro.debuggable") == "1":
        findings.append(
            {
                "rule_id": "AVF-ADB-003",
                "severity": "MEDIUM",
                "category": "android-host",
                "target": target_label,
                "title": "Android build is debuggable (ro.debuggable=1)",
                "detail": "Connected device runs a userdebug/eng build.",
                "remediation": "Use release-keys user builds outside development/testing.",
            }
        )

    return {
        "scan_type": "adb-posture",
        "available": True,
        "connected": True,
        "serial": target_serial,
        "devices": devices,
        "host_posture": {
            "model": props.get("ro.product.model", ""),
            "device": props.get("ro.product.device", ""),
            "android_release": props.get("ro.build.version.release", ""),
            "security_patch": props.get("ro.build.version.security_patch", ""),
            "verified_boot_state": props.get("ro.boot.verifiedbootstate", ""),
            "vbmeta_device_state": props.get("ro.boot.vbmeta.device_state", ""),
            "ro_debuggable": props.get("ro.debuggable", ""),
            "ro_secure": props.get("ro.secure", ""),
            "abilist": props.get("ro.product.cpu.abilist", ""),
            "selinux": selinux,
            "host_page_size": host_page_size,
        },
        "findings": findings,
    }
