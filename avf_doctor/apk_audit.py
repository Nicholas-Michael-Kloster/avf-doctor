"""Pure-stdlib Android APK Signing Block (v1/v2/v3/v3.1) & native .so ELF auditor."""

from __future__ import annotations

import io
import os
import posixpath
import struct
import zipfile
from pathlib import Path
from typing import Any

from .elf_audit import PAGE_16K, _grade_from_score, audit_elf_bytes

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_V2_ID = 0x7109871A
APK_SIG_V3_ID = 0xF05368C0
APK_SIG_V31_ID = 0x1B93AD61
APK_STAMP_V1_ID = 0x2B09189E
APK_STAMP_V2_ID = 0x6DFF800D

DEFAULT_MAX_SO_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_SO_FILES = 128


def _is_unsafe_zip_path(name: str) -> bool:
    """Return True if a ZIP entry name attempts path traversal or absolute path writes."""
    if not name or "\x00" in name or "\\" in name:
        return True
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        return True
    norm = posixpath.normpath(name)
    if norm == ".." or norm.startswith("../") or "/../" in f"/{norm}/":
        return True
    return False


def _find_eocd_offset(data: bytes) -> int | None:
    """Locate ZIP End of Central Directory record offset (scanning backwards up to 65 KiB)."""
    if len(data) < 22:
        return None
    min_off = max(0, len(data) - 65557)
    for pos in range(len(data) - 22, min_off - 1, -1):
        if data[pos : pos + 4] == b"PK\x05\x06":
            comment_len = struct.unpack_from("<H", data, pos + 20)[0]
            if pos + 22 + comment_len <= len(data):
                return pos
    return None


def inspect_apk_signing_block(data: bytes) -> dict[str, Any]:
    """Parse Android APK Signing Block (v2/v3/v3.1) directly from raw APK bytes."""
    result: dict[str, Any] = {
        "has_signing_block": False,
        "v2": False,
        "v3": False,
        "v3_1": False,
        "source_stamp": False,
        "block_ids": [],
        "error": None,
    }
    eocd = _find_eocd_offset(data)
    if eocd is None:
        return result

    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    if cd_offset < 32 or cd_offset > len(data):
        return result

    # APK Signing Block sits immediately before Central Directory:
    # [uint64 size_of_block] [pairs...] [uint64 size_of_block] [16-byte magic "APK Sig Block 42"]
    magic_start = cd_offset - 16
    if data[magic_start:cd_offset] != APK_SIG_BLOCK_MAGIC:
        return result

    footer_size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    total_size = footer_size + 8
    if total_size < 32 or total_size > cd_offset:
        result["error"] = "Invalid APK Signing Block footer size"
        return result

    block_start = cd_offset - total_size
    header_size = struct.unpack_from("<Q", data, block_start)[0]
    if header_size != footer_size:
        result["error"] = "APK Signing Block leading/trailing size mismatch"
        return result

    result["has_signing_block"] = True
    pos = block_start + 8
    pairs_end = cd_offset - 24
    seen_ids: list[str] = []

    while pos + 12 <= pairs_end:
        pair_len = struct.unpack_from("<Q", data, pos)[0]
        pos += 8
        if pair_len < 4 or pos + pair_len > pairs_end:
            result["error"] = "Malformed APK Signing Block ID-value pair"
            break
        pair_id = struct.unpack_from("<I", data, pos)[0]
        seen_ids.append(f"0x{pair_id:08x}")
        if pair_id == APK_SIG_V2_ID:
            result["v2"] = True
        elif pair_id == APK_SIG_V3_ID:
            result["v3"] = True
        elif pair_id == APK_SIG_V31_ID:
            result["v3_1"] = True
        elif pair_id in (APK_STAMP_V1_ID, APK_STAMP_V2_ID):
            result["source_stamp"] = True
        pos += pair_len

    result["block_ids"] = seen_ids
    return result


def _stored_entry_data_offset(data: bytes, zinfo: zipfile.ZipInfo) -> int | None:
    """Compute exact file offset where a ZIP entry's payload begins using its local file header."""
    off = zinfo.header_offset
    if off < 0 or off + 30 > len(data):
        return None
    if data[off : off + 4] != b"PK\x03\x04":
        return None
    fname_len, extra_len = struct.unpack_from("<HH", data, off + 26)
    payload_off = off + 30 + fname_len + extra_len
    if payload_off > len(data):
        return None
    return payload_off


def audit_apk_bytes(
    data: bytes,
    path: str = "<memory.apk>",
    *,
    max_so_bytes: int = DEFAULT_MAX_SO_BYTES,
    max_so_files: int = DEFAULT_MAX_SO_FILES,
) -> dict[str, Any]:
    """Audit an Android APK from bytes (zip-slip safe, bounded in-memory reads)."""
    target_str = str(path)
    if len(data) < 22 or data[:2] != b"PK":
        return {
            "path": target_str,
            "size_bytes": len(data),
            "is_apk": False,
            "reason": "Not a ZIP/APK archive",
            "findings": [],
        }

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        return {
            "path": target_str,
            "size_bytes": len(data),
            "is_apk": False,
            "reason": f"Invalid ZIP archive: {exc}",
            "findings": [],
        }

    findings: list[dict[str, Any]] = []
    unsafe_entries: list[str] = []
    dex_files: list[str] = []
    has_manifest = False
    v1_sf = False
    v1_cert = False
    so_infos: list[zipfile.ZipInfo] = []

    with zf:
        infos = zf.infolist()
        for info in infos:
            name = info.filename
            if _is_unsafe_zip_path(name):
                unsafe_entries.append(name)
                continue
            if name == "AndroidManifest.xml":
                has_manifest = True
            elif name.startswith("classes") and name.endswith(".dex") and "/" not in name:
                dex_files.append(name)
            elif name.startswith("META-INF/"):
                upper = name.upper()
                if upper.endswith(".SF"):
                    v1_sf = True
                elif upper.endswith((".RSA", ".DSA", ".EC")):
                    v1_cert = True
            elif name.startswith("lib/") and name.endswith(".so"):
                so_infos.append(info)

        if unsafe_entries:
            findings.append(
                {
                    "rule_id": "AVF-APK-001",
                    "severity": "CRITICAL",
                    "category": "apk-integrity",
                    "target": target_str,
                    "title": "Zip-slip path traversal entry detected in APK",
                    "detail": f"Unsafe ZIP member path(s) skipped: {unsafe_entries[:5]}",
                    "remediation": "Reject untrusted archive and inspect packaging pipeline.",
                }
            )

        sig_block = inspect_apk_signing_block(data)
        v1_signed = v1_sf and v1_cert
        schemes = {
            "v1": v1_signed,
            "v2": sig_block["v2"],
            "v3": sig_block["v3"],
            "v3_1": sig_block["v3_1"],
            "source_stamp": sig_block["source_stamp"],
            "has_signing_block": sig_block["has_signing_block"],
            "block_ids": sig_block["block_ids"],
        }

        if not (v1_signed or sig_block["v2"] or sig_block["v3"] or sig_block["v3_1"]):
            findings.append(
                {
                    "rule_id": "AVF-APK-002",
                    "severity": "HIGH",
                    "category": "apk-signing",
                    "target": target_str,
                    "title": "Unsigned APK (no v1/v2/v3/v3.1 signature detected)",
                    "detail": f"{target_str} has neither JAR v1 signatures nor an APK Signing Block.",
                    "remediation": "Sign release builds with apksigner enabling v2 and v3 schemes.",
                }
            )
        elif v1_signed and not (sig_block["v2"] or sig_block["v3"] or sig_block["v3_1"]):
            findings.append(
                {
                    "rule_id": "AVF-APK-003",
                    "severity": "MEDIUM",
                    "category": "apk-signing",
                    "target": target_str,
                    "title": "Legacy v1-only APK signature (missing v2/v3)",
                    "detail": (
                        f"{target_str} uses JAR v1 signing only; Android 11+ (API 30+) requires "
                        "APK Signature Scheme v2+ for targetSdkVersion >= 30."
                    ),
                    "remediation": "Sign with apksigner to add APK Signature Scheme v2 and v3.",
                }
            )

        native_libs: list[dict[str, Any]] = []
        abis: set[str] = set()
        zip_unaligned_16k: list[str] = []
        elf_unaligned_16k: list[str] = []

        for info in so_infos[:max_so_files]:
            parts = info.filename.split("/")
            abi = parts[1] if len(parts) >= 3 else "unknown"
            abis.add(abi)

            if info.file_size > max_so_bytes:
                native_libs.append(
                    {
                        "entry": info.filename,
                        "abi": abi,
                        "size_bytes": info.file_size,
                        "skipped": True,
                        "reason": f"Exceeds max_so_bytes ({info.file_size} > {max_so_bytes})",
                    }
                )
                continue

            with zf.open(info, "r") as member_fp:
                so_bytes = member_fp.read(max_so_bytes + 1)
            if len(so_bytes) > max_so_bytes:
                native_libs.append(
                    {
                        "entry": info.filename,
                        "abi": abi,
                        "size_bytes": len(so_bytes),
                        "skipped": True,
                        "reason": "Decompressed size exceeds max_so_bytes bound",
                    }
                )
                continue

            elf_res = audit_elf_bytes(so_bytes, path=f"{target_str}!/{info.filename}")

            # Check ZIP stored alignment for uncompressed .so (Android 16 16 KiB mmap requirement)
            zip_stored = info.compress_type == zipfile.ZIP_STORED
            payload_off = _stored_entry_data_offset(data, info) if zip_stored else None
            zip_aligned_16k = (payload_off % PAGE_16K == 0) if payload_off is not None else None

            if zip_stored and zip_aligned_16k is False and abi in ("arm64-v8a", "x86_64"):
                zip_unaligned_16k.append(info.filename)
                findings.append(
                    {
                        "rule_id": "AVF-APK-004",
                        "severity": "HIGH",
                        "category": "android-16k",
                        "target": f"{target_str}!/{info.filename}",
                        "title": "Uncompressed native .so is not 16 KiB-aligned inside ZIP",
                        "detail": (
                            f"{info.filename} (ZIP_STORED) starts at file offset 0x{payload_off:x}, "
                            "which is not a multiple of 0x4000 (16 KiB)."
                        ),
                        "remediation": "Run zipalign -P 16 -f -v 4 in.apk out.apk before signing.",
                    }
                )

            if elf_res.get("is_elf") and not elf_res["android_16k"]["page_16k_ready"]:
                elf_unaligned_16k.append(info.filename)

            findings.extend(elf_res.get("findings", []))

            native_libs.append(
                {
                    "entry": info.filename,
                    "abi": abi,
                    "compressed": not zip_stored,
                    "zip_payload_offset": payload_off,
                    "zip_aligned_16k": zip_aligned_16k,
                    "elf": elf_res,
                }
            )

    # Aggregate score
    score = 100
    if unsafe_entries:
        score -= 40
    if not (v1_signed or sig_block["v2"] or sig_block["v3"] or sig_block["v3_1"]):
        score -= 20
    elif v1_signed and not (sig_block["v2"] or sig_block["v3"] or sig_block["v3_1"]):
        score -= 10
    if elf_unaligned_16k or zip_unaligned_16k:
        score -= 20
    elf_scores = [lib["elf"]["score"] for lib in native_libs if lib.get("elf", {}).get("is_elf")]
    if elf_scores:
        avg_elf = sum(elf_scores) / len(elf_scores)
        score = int(round(min(score, (score * 0.5) + (avg_elf * 0.5))))
    score = max(0, min(100, score))

    all_16k_ready = not elf_unaligned_16k and not zip_unaligned_16k

    return {
        "path": target_str,
        "size_bytes": len(data),
        "is_apk": True,
        "has_manifest": has_manifest,
        "dex_count": len(dex_files),
        "dex_files": sorted(dex_files),
        "signing": schemes,
        "abis": sorted(abis),
        "native_lib_count": len(so_infos),
        "native_libs_audited": len(native_libs),
        "native_libs": native_libs,
        "android_16k": {
            "page_16k_ready": all_16k_ready,
            "elf_unaligned_libs": elf_unaligned_16k,
            "zip_unaligned_libs": zip_unaligned_16k,
        },
        "unsafe_zip_entries": unsafe_entries,
        "score": score,
        "grade": _grade_from_score(score),
        "findings": findings,
    }


def audit_apk_file(
    path: str | os.PathLike[str],
    *,
    max_apk_bytes: int = 512 * 1024 * 1024,
    max_so_bytes: int = DEFAULT_MAX_SO_BYTES,
    max_so_files: int = DEFAULT_MAX_SO_FILES,
) -> dict[str, Any]:
    """Read and audit an APK file from disk with bounded read protection."""
    p = Path(path)
    if not p.exists() or not p.is_file():
        return {
            "path": str(p),
            "size_bytes": 0,
            "is_apk": False,
            "reason": "APK file not found or not a regular file",
            "findings": [],
        }
    try:
        st_size = p.stat().st_size
        if st_size > max_apk_bytes:
            return {
                "path": str(p),
                "size_bytes": st_size,
                "is_apk": False,
                "reason": f"APK exceeds max_apk_bytes limit ({st_size} > {max_apk_bytes})",
                "findings": [],
            }
        raw = p.read_bytes()
    except OSError as exc:
        return {
            "path": str(p),
            "size_bytes": 0,
            "is_apk": False,
            "reason": f"Unreadable APK file: {exc}",
            "findings": [],
        }
    return audit_apk_bytes(
        raw,
        path=str(p),
        max_so_bytes=max_so_bytes,
        max_so_files=max_so_files,
    )
