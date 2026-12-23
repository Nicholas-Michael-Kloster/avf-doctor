"""avf-doctor: Zero-dependency Android 16 AVF & 16 KiB ARM64 ELF/APK Hardening Auditor."""

from __future__ import annotations

__version__ = "0.1.0"

from .apk_audit import audit_apk_bytes, audit_apk_file
from .avf_probe import (
    collect_adb_posture,
    decode_virtio_modalias,
    scan_avf_environment,
    scan_virtio_devices,
)
from .elf_audit import audit_elf_bytes, audit_elf_file
from .report import (
    attach_merkle_receipt,
    compute_merkle_receipt,
    to_json,
    to_markdown,
    to_sarif,
    to_terminal,
)

__all__ = [
    "__version__",
    "audit_elf_bytes",
    "audit_elf_file",
    "audit_apk_bytes",
    "audit_apk_file",
    "decode_virtio_modalias",
    "scan_virtio_devices",
    "scan_avf_environment",
    "collect_adb_posture",
    "compute_merkle_receipt",
    "attach_merkle_receipt",
    "to_json",
    "to_markdown",
    "to_sarif",
    "to_terminal",
]
