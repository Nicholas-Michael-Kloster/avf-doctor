"""Unit tests for avf_doctor.apk_audit (APK Signing Block v1/v2/v3, 16 KiB .so, zip-slip)."""

from __future__ import annotations

import io
import struct
import sys
import unittest
import zipfile
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from avf_doctor.apk_audit import (
    APK_SIG_BLOCK_MAGIC,
    APK_SIG_V2_ID,
    APK_SIG_V3_ID,
    APK_SIG_V31_ID,
    audit_apk_bytes,
    inspect_apk_signing_block,
)
try:
    from tests.test_elf_audit import build_synthetic_elf64
except ModuleNotFoundError:
    from test_elf_audit import build_synthetic_elf64


def inject_apk_signing_block(zip_bytes: bytes, pair_ids: list[int]) -> bytes:
    """Insert a valid Android APK Signing Block right before the ZIP Central Directory."""
    eocd_pos = zip_bytes.rfind(b"PK\x05\x06")
    assert eocd_pos > 0
    cd_offset = struct.unpack_from("<I", zip_bytes, eocd_pos + 16)[0]

    pairs = bytearray()
    for pid in pair_ids:
        payload = b"DEMO_SIG_PAYLOAD"
        pair_len = 4 + len(payload)
        pairs.extend(struct.pack("<QI", pair_len, pid))
        pairs.extend(payload)

    # size_of_block excludes the leading 8-byte size field itself, includes pairs + 8-byte footer size + 16-byte magic
    size_of_block = len(pairs) + 8 + 16
    sig_block = struct.pack("<Q", size_of_block) + bytes(pairs) + struct.pack("<Q", size_of_block) + APK_SIG_BLOCK_MAGIC

    new_cd_offset = cd_offset + len(sig_block)
    out = bytearray()
    out.extend(zip_bytes[:cd_offset])
    out.extend(sig_block)
    out.extend(zip_bytes[cd_offset:])

    new_eocd_pos = eocd_pos + len(sig_block)
    struct.pack_into("<I", out, new_eocd_pos + 16, new_cd_offset)
    return bytes(out)


def build_synthetic_apk(
    *,
    so_align: int = 0x4000,
    so_pie: bool = True,
    compress_so: bool = True,
    align_zip_16k: bool = False,
    v1_sign: bool = False,
    sig_block_ids: list[int] | None = None,
    include_zip_slip: bool = False,
) -> bytes:
    so_bytes = build_synthetic_elf64(
        e_type=3 if so_pie else 2,
        e_machine=183,
        pt_load_align=so_align,
        has_relro=True,
        bind_now=True,
        has_canary=True,
        bti_note=True,
        pac_note=True,
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>", compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32, compress_type=zipfile.ZIP_DEFLATED)
        if v1_sign:
            zf.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\n")
            zf.writestr("META-INF/CERT.RSA", b"\x30\x82\x00\x10FAKECERT")
        if include_zip_slip:
            zi_bad = zipfile.ZipInfo("../../evil.so")
            zf.writestr(zi_bad, b"nope")

        if not compress_so and align_zip_16k:
            # Pad with a small stored entry so lib/arm64-v8a/libnative.so lands on exact 0x4000 boundary
            name = "lib/arm64-v8a/libnative.so"
            cur_pos = buf.tell()
            hdr_len = 30 + len(name)
            rem = (cur_pos + hdr_len) % 0x4000
            if rem != 0:
                # Extra field padding in ZipInfo aligns payload offset cleanly!
                pad_needed = (0x4000 - rem) % 0x4000
                zi = zipfile.ZipInfo(name)
                zi.compress_type = zipfile.ZIP_STORED
                zi.extra = b"\x00" * pad_needed
                zf.writestr(zi, so_bytes)
            else:
                zf.writestr(name, so_bytes, compress_type=zipfile.ZIP_STORED)
        else:
            ctype = zipfile.ZIP_DEFLATED if compress_so else zipfile.ZIP_STORED
            zf.writestr("lib/arm64-v8a/libnative.so", so_bytes, compress_type=ctype)

    raw = buf.getvalue()
    if sig_block_ids:
        raw = inject_apk_signing_block(raw, sig_block_ids)
    return raw


class TestApkAudit(unittest.TestCase):
    def test_v2_v3_16k_hardened_apk_passes_cleanly(self) -> None:
        apk = build_synthetic_apk(
            so_align=0x4000,
            compress_so=False,
            align_zip_16k=True,
            sig_block_ids=[APK_SIG_V2_ID, APK_SIG_V3_ID, APK_SIG_V31_ID],
        )
        sb = inspect_apk_signing_block(apk)
        self.assertTrue(sb["has_signing_block"])
        self.assertTrue(sb["v2"])
        self.assertTrue(sb["v3"])
        self.assertTrue(sb["v3_1"])

        res = audit_apk_bytes(apk, path="clean-16k.apk")
        self.assertTrue(res["is_apk"])
        self.assertTrue(res["has_manifest"])
        self.assertEqual(res["dex_count"], 1)
        self.assertTrue(res["signing"]["v2"])
        self.assertTrue(res["signing"]["v3"])
        self.assertTrue(res["android_16k"]["page_16k_ready"])
        self.assertEqual(res["native_libs"][0]["zip_aligned_16k"], True)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A")
        self.assertEqual(res["findings"], [])

    def test_4k_unaligned_so_and_unaligned_zip_stored_flagged(self) -> None:
        apk = build_synthetic_apk(
            so_align=0x1000,
            compress_so=False,
            align_zip_16k=False,
            v1_sign=True,
            sig_block_ids=None,
        )
        res = audit_apk_bytes(apk, path="legacy-4k.apk")
        self.assertTrue(res["is_apk"])
        self.assertTrue(res["signing"]["v1"])
        self.assertFalse(res["signing"]["v2"])
        self.assertFalse(res["android_16k"]["page_16k_ready"])
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("AVF-APK-003", rule_ids)  # v1-only signature
        self.assertIn("AVF-APK-004", rule_ids)  # ZIP stored .so not 16K aligned
        self.assertIn("AVF-ELF-005", rule_ids)  # ELF PT_LOAD < 0x4000

    def test_zip_slip_detected_and_never_extracted(self) -> None:
        apk = build_synthetic_apk(include_zip_slip=True, sig_block_ids=[APK_SIG_V2_ID])
        res = audit_apk_bytes(apk, path="zipslip.apk")
        self.assertEqual(res["unsafe_zip_entries"], ["../../evil.so"])
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("AVF-APK-001", rule_ids)

    def test_non_zip_file_handled_gracefully(self) -> None:
        res = audit_apk_bytes(b"#!/bin/bash\necho not an apk\n", path="not_apk.sh")
        self.assertFalse(res["is_apk"])
        self.assertIn("Not a ZIP/APK", res["reason"])


if __name__ == "__main__":
    unittest.main()
