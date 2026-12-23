"""Unit tests for avf_doctor.elf_audit using synthetic ELF64/ELF32 binaries."""

from __future__ import annotations

import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from avf_doctor.elf_audit import (
    DF_1_NOW,
    DF_1_PIE,
    DF_BIND_NOW,
    DT_BIND_NOW,
    DT_FLAGS,
    DT_FLAGS_1,
    DT_NEEDED,
    DT_NULL,
    GNU_PROPERTY_AARCH64_FEATURE_1_AND,
    GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
    GNU_PROPERTY_AARCH64_FEATURE_1_PAC,
    NT_ANDROID_PAD_SEGMENT,
    NT_GNU_PROPERTY_TYPE_0,
    PF_R,
    PF_W,
    PF_X,
    PT_DYNAMIC,
    PT_GNU_PROPERTY,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    PT_NOTE,
    SHF_EXECINSTR,
    SHT_DYNAMIC,
    SHT_DYNSYM,
    SHT_NOTE,
    SHT_PROGBITS,
    SHT_STRTAB,
    SHT_SYMTAB,
    audit_elf_bytes,
    audit_elf_file,
)


def build_synthetic_elf64(
    *,
    e_type: int = 3,  # ET_DYN (PIE)
    e_machine: int = 183,  # AArch64
    pt_load_align: int = 0x4000,
    has_relro: bool = True,
    bind_now: bool = True,
    exec_stack: bool = False,
    has_canary: bool = True,
    bti_note: bool = True,
    pac_note: bool = True,
    bti_insn: bool = False,
    pac_insn: bool = False,
    android_pad_note: bool = False,
    debug_info: bool = False,
    needed_libs: list[str] | None = None,
    rpath: str | None = None,
    text_bytes: bytes | None = None,
) -> bytes:
    """Build a valid minimal ELF64 binary with controlled hardening properties."""
    needed_libs = needed_libs if needed_libs is not None else ["libc.so.6"]

    # Build .dynstr
    dynstr = bytearray(b"\x00")
    needed_offs: list[int] = []
    for lib in needed_libs:
        needed_offs.append(len(dynstr))
        dynstr.extend(lib.encode("utf-8") + b"\x00")
    rpath_off: int | None = None
    if rpath is not None:
        rpath_off = len(dynstr)
        dynstr.extend(rpath.encode("utf-8") + b"\x00")
    canary_off: int | None = None
    if has_canary:
        canary_off = len(dynstr)
        dynstr.extend(b"__stack_chk_fail\x00")

    # Build .dynsym (24 bytes per Elf64_Sym)
    dynsym = bytearray(24)  # null symbol
    if canary_off is not None:
        dynsym.extend(struct.pack("<IBBHQQ", canary_off, 0x12, 0, 0, 0, 0))

    # Build .dynamic (16 bytes per Elf64_Dyn)
    dynamic = bytearray()
    for off in needed_offs:
        dynamic.extend(struct.pack("<QQ", DT_NEEDED, off))
    if rpath_off is not None:
        dynamic.extend(struct.pack("<QQ", 29, rpath_off))  # DT_RUNPATH
    if bind_now:
        dynamic.extend(struct.pack("<QQ", DT_BIND_NOW, 0))
        dynamic.extend(struct.pack("<QQ", DT_FLAGS, DF_BIND_NOW))
        dynamic.extend(struct.pack("<QQ", DT_FLAGS_1, DF_1_NOW | (DF_1_PIE if e_type == 3 else 0)))
    dynamic.extend(struct.pack("<QQ", DT_NULL, 0))

    # Build .note.gnu.property
    gnu_note = bytearray()
    feat = (GNU_PROPERTY_AARCH64_FEATURE_1_BTI if bti_note else 0) | (
        GNU_PROPERTY_AARCH64_FEATURE_1_PAC if pac_note else 0
    )
    if feat:
        # Property record: type(4), datasz(4), feat(4), pad(4) -> 16 bytes
        prop = struct.pack("<IIII", GNU_PROPERTY_AARCH64_FEATURE_1_AND, 4, feat, 0)
        gnu_note.extend(struct.pack("<III", 4, len(prop), NT_GNU_PROPERTY_TYPE_0))
        gnu_note.extend(b"GNU\x00")
        gnu_note.extend(prop)

    # Build .note.android.pad_segment
    pad_note = bytearray()
    if android_pad_note:
        pad_note.extend(struct.pack("<III", 8, 4, NT_ANDROID_PAD_SEGMENT))
        pad_note.extend(b"Android\x00")
        pad_note.extend(struct.pack("<I", 1))

    # Build .text
    if text_bytes is not None:
        text = bytearray(text_bytes)
    else:
        text = bytearray()
        if bti_insn:
            text.extend(struct.pack("<I", 0xD503245F))  # bti c
        if pac_insn:
            text.extend(struct.pack("<I", 0xD503233F))  # paciasp
            text.extend(struct.pack("<I", 0xD50323BF))  # autiasp
        text.extend(struct.pack("<I", 0xD65F03C0) * 8)  # ret

    # Section string table (.shstrtab)
    shstr = bytearray(b"\x00")

    def add_shname(name: str) -> int:
        o = len(shstr)
        shstr.extend(name.encode("ascii") + b"\x00")
        return o

    # Program headers: PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, optional PT_GNU_RELRO, optional PT_GNU_PROPERTY, optional PT_NOTE
    ph_specs: list[tuple[int, int, int, int, int, int, int]] = []  # (type, flags, off, vaddr, filesz, memsz, align)
    num_ph = 4 + (1 if has_relro else 0) + (1 if gnu_note else 0) + (1 if pad_note else 0)
    ehdr_size = 64
    phoff = ehdr_size
    phentsize = 56
    data_start = phoff + num_ph * phentsize
    # Align to 16 bytes
    data_start = (data_start + 15) & ~15

    blob = bytearray(data_start)

    def append_chunk(chunk: bytes) -> tuple[int, int]:
        while len(blob) % 8 != 0:
            blob.append(0)
        off = len(blob)
        blob.extend(chunk)
        return off, len(chunk)

    text_off, text_sz = append_chunk(bytes(text))
    dynstr_off, dynstr_sz = append_chunk(bytes(dynstr))
    dynsym_off, dynsym_sz = append_chunk(bytes(dynsym))
    dynamic_off, dynamic_sz = append_chunk(bytes(dynamic))
    gnu_note_off, gnu_note_sz = append_chunk(bytes(gnu_note)) if gnu_note else (0, 0)
    pad_note_off, pad_note_sz = append_chunk(bytes(pad_note)) if pad_note else (0, 0)
    debug_off, debug_sz = append_chunk(b"\x01\x02\x03\x04" * 8) if debug_info else (0, 0)

    # Assemble sections list
    # idx 0: SHT_NULL
    # idx 1: .text
    # idx 2: .dynstr
    # idx 3: .dynsym (link=2)
    # idx 4: .dynamic (link=2)
    # optional: .note.gnu.property, .note.android.pad_segment, .debug_info
    # last: .shstrtab
    sec_defs: list[tuple[int, int, int, int, int, int, int, int, int, int]] = []
    sec_defs.append((0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    sec_defs.append((add_shname(".text"), SHT_PROGBITS, SHF_EXECINSTR | 0x2, text_off, text_off, text_sz, 0, 0, 16, 0))
    sec_defs.append((add_shname(".dynstr"), SHT_STRTAB, 0x2, dynstr_off, dynstr_off, dynstr_sz, 0, 0, 1, 0))
    sec_defs.append((add_shname(".dynsym"), SHT_DYNSYM, 0x2, dynsym_off, dynsym_off, dynsym_sz, 2, 0, 8, 24))
    sec_defs.append((add_shname(".dynamic"), SHT_DYNAMIC, 0x3, dynamic_off, dynamic_off, dynamic_sz, 2, 0, 8, 16))
    if gnu_note_sz:
        sec_defs.append((add_shname(".note.gnu.property"), SHT_NOTE, 0x2, gnu_note_off, gnu_note_off, gnu_note_sz, 0, 0, 8, 0))
    if pad_note_sz:
        sec_defs.append((add_shname(".note.android.pad_segment"), SHT_NOTE, 0x2, pad_note_off, pad_note_off, pad_note_sz, 0, 0, 4, 0))
    if debug_sz:
        sec_defs.append((add_shname(".debug_info"), SHT_PROGBITS, 0, 0, debug_off, debug_sz, 0, 0, 1, 0))
        sec_defs.append((add_shname(".symtab"), SHT_SYMTAB, 0, 0, dynsym_off, dynsym_sz, 2, 0, 8, 24))

    shstr_name_off = add_shname(".shstrtab")
    shstr_off, shstr_sz = append_chunk(bytes(shstr))
    shstrndx = len(sec_defs)
    sec_defs.append((shstr_name_off, SHT_STRTAB, 0, 0, shstr_off, shstr_sz, 0, 0, 1, 0))

    while len(blob) % 8 != 0:
        blob.append(0)
    shoff = len(blob)
    for s in sec_defs:
        blob.extend(struct.pack("<IIQQQQIIQQ", *s))

    # Build program headers
    ph_specs.append((PT_LOAD, PF_R | PF_X, 0, 0, len(blob), len(blob), pt_load_align))
    ph_specs.append((PT_DYNAMIC, PF_R | PF_W, dynamic_off, dynamic_off, dynamic_sz, dynamic_sz, 8))
    ph_specs.append((PT_INTERP, PF_R, dynstr_off, dynstr_off, min(8, dynstr_sz), min(8, dynstr_sz), 1))
    stack_flags = (PF_R | PF_W | PF_X) if exec_stack else (PF_R | PF_W)
    ph_specs.append((PT_GNU_STACK, stack_flags, 0, 0, 0, 0, 16))
    if has_relro:
        ph_specs.append((PT_GNU_RELRO, PF_R, dynamic_off, dynamic_off, dynamic_sz, dynamic_sz, 1))
    if gnu_note_sz:
        ph_specs.append((PT_GNU_PROPERTY, PF_R, gnu_note_off, gnu_note_off, gnu_note_sz, gnu_note_sz, 8))
    if pad_note_sz:
        ph_specs.append((PT_NOTE, PF_R, pad_note_off, pad_note_off, pad_note_sz, pad_note_sz, 4))

    # Write ELF64 Header
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        e_machine,
        1,
        text_off,
        phoff,
        shoff,
        0,
        ehdr_size,
        phentsize,
        len(ph_specs),
        64,
        len(sec_defs),
        shstrndx,
    )
    blob[0:64] = ehdr

    # Write Program Headers
    pos = phoff
    for p_type, p_flags, p_off, p_vaddr, p_filesz, p_memsz, p_align in ph_specs:
        blob[pos : pos + 56] = struct.pack("<IIQQQQQQ", p_type, p_flags, p_off, p_vaddr, p_vaddr, p_filesz, p_memsz, p_align)
        pos += 56

    return bytes(blob)


class TestElfAudit(unittest.TestCase):
    def test_hardened_aarch64_16k_elf_scores_100_grade_a(self) -> None:
        raw = build_synthetic_elf64(
            e_type=3,
            e_machine=183,
            pt_load_align=0x4000,
            has_relro=True,
            bind_now=True,
            exec_stack=False,
            has_canary=True,
            bti_note=True,
            pac_note=True,
            android_pad_note=True,
        )
        res = audit_elf_bytes(raw, path="hardened_arm64")
        self.assertTrue(res["is_elf"])
        self.assertEqual(res["arch"], "AArch64")
        self.assertTrue(res["hardening"]["pie"])
        self.assertEqual(res["hardening"]["relro"], "full")
        self.assertTrue(res["hardening"]["nx"])
        self.assertTrue(res["hardening"]["canary"])
        self.assertTrue(res["hardening"]["bti"])
        self.assertTrue(res["hardening"]["pac"])
        self.assertTrue(res["android_16k"]["page_16k_ready"])
        self.assertTrue(res["android_16k"]["has_android_pad_segment_note"])
        self.assertEqual(res["dynamic"]["dt_needed"], ["libc.so.6"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A")
        self.assertEqual(res["findings"], [])

    def test_non_pie_4k_unhardened_elf_flags_expected_rules(self) -> None:
        raw = build_synthetic_elf64(
            e_type=2,  # ET_EXEC non-PIE
            e_machine=183,
            pt_load_align=0x1000,  # 4 KiB - fails Android 16 16 KiB check!
            has_relro=False,
            bind_now=False,
            exec_stack=True,
            has_canary=False,
            bti_note=False,
            pac_note=False,
            debug_info=True,
            rpath="/tmp/unsafe:.",
        )
        res = audit_elf_bytes(raw, path="legacy_4k_exec")
        self.assertTrue(res["is_elf"])
        self.assertFalse(res["hardening"]["pie"])
        self.assertEqual(res["hardening"]["relro"], "none")
        self.assertFalse(res["hardening"]["nx"])
        self.assertFalse(res["hardening"]["canary"])
        self.assertFalse(res["android_16k"]["page_16k_ready"])
        self.assertEqual(res["android_16k"]["min_pt_load_align"], 0x1000)
        self.assertTrue(res["hardening"]["debug_info"])
        self.assertFalse(res["hardening"]["stripped"])
        self.assertEqual(res["grade"], "F")

        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("AVF-ELF-001", rule_ids)  # Non-PIE
        self.assertIn("AVF-ELF-002", rule_ids)  # Missing RELRO
        self.assertIn("AVF-ELF-003", rule_ids)  # Exec stack
        self.assertIn("AVF-ELF-004", rule_ids)  # No canary
        self.assertIn("AVF-ELF-005", rule_ids)  # 4K != 16K
        self.assertIn("AVF-ELF-006", rule_ids)  # No BTI/PAC
        self.assertIn("AVF-ELF-007", rule_ids)  # Debug info
        self.assertIn("AVF-ELF-009", rule_ids)  # Insecure RUNPATH

    def test_aarch64_bti_and_pac_detected_via_instruction_scan(self) -> None:
        raw = build_synthetic_elf64(
            bti_note=False,
            pac_note=False,
            bti_insn=True,
            pac_insn=True,
        )
        res = audit_elf_bytes(raw, path="insn_only_cfi")
        self.assertFalse(res["hardening"]["bti_note"])
        self.assertFalse(res["hardening"]["pac_note"])
        self.assertGreaterEqual(res["hardening"]["bti_insns"], 1)
        self.assertGreaterEqual(res["hardening"]["pac_insns"], 2)
        self.assertTrue(res["hardening"]["bti"])
        self.assertTrue(res["hardening"]["pac"])

    def test_high_entropy_executable_section_flagged(self) -> None:
        # Uniform pseudo-random 0..255 bytes repeated -> Shannon entropy 8.0
        high_ent_code = bytes(range(256)) * 16
        raw = build_synthetic_elf64(text_bytes=high_ent_code)
        res = audit_elf_bytes(raw, path="packed_elf")
        self.assertGreaterEqual(res["entropy"]["max_section_entropy"], 7.99)
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("AVF-ELF-008", rule_ids)

    def test_non_elf_script_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "restore-backup"
            script.write_text("#!/bin/sh\necho hello\n", encoding="utf-8")
            res = audit_elf_file(script)
            self.assertFalse(res["is_elf"])
            self.assertIn("Not an ELF", res["reason"])
            self.assertEqual(res["findings"], [])

    def test_elf32_basic_support(self) -> None:
        # Minimal valid ELF32 ARM header + 1 PT_LOAD (p_align=0x4000) + PT_GNU_STACK (RW)
        e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
        phoff = 52
        ehdr = e_ident + struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, phoff, 0, 0, 52, 32, 2, 40, 0, 0)
        ph1 = struct.pack("<IIIIIIII", PT_LOAD, 0, 0, 0, 116, 116, PF_R | PF_X, 0x4000)
        ph2 = struct.pack("<IIIIIIII", PT_GNU_STACK, 0, 0, 0, 0, 0, PF_R | PF_W, 4)
        res = audit_elf_bytes(ehdr + ph1 + ph2, path="arm32.so")
        self.assertTrue(res["is_elf"])
        self.assertEqual(res["elf_class"], "ELF32")
        self.assertEqual(res["arch"], "ARM")
        self.assertTrue(res["hardening"]["pie"])
        self.assertTrue(res["hardening"]["nx"])
        self.assertTrue(res["android_16k"]["page_16k_ready"])


if __name__ == "__main__":
    unittest.main()
