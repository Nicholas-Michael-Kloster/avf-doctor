"""Pure-stdlib ELF64/ELF32 hardening and Android 16 (16 KiB PT_LOAD) auditor."""

from __future__ import annotations

import math
import os
import struct
from collections import Counter
from pathlib import Path
from typing import Any

ELF_MAGIC = b"\x7fELF"

ET_NAMES = {
    0: "NONE",
    1: "REL",
    2: "EXEC",
    3: "DYN",
    4: "CORE",
}

EM_NAMES = {
    3: "x86",
    8: "MIPS",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_GNU_PROPERTY = 0x6474E553

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_DYNSYM = 11

SHF_EXECINSTR = 0x4

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

NT_GNU_PROPERTY_TYPE_0 = 5
NT_ANDROID_PAD_SEGMENT = 4
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_AARCH64_FEATURE_1_BTI = 0x1
GNU_PROPERTY_AARCH64_FEATURE_1_PAC = 0x2

PAGE_16K = 0x4000
HIGH_ENTROPY_THRESHOLD = 7.2
MAX_CODE_SCAN_BYTES = 4 * 1024 * 1024
MAX_SECTION_ENTROPY_SAMPLE = 2 * 1024 * 1024
MAX_SYMBOLS_SCAN = 200_000

CANARY_SYMBOLS = frozenset(
    {
        "__stack_chk_fail",
        "__stack_chk_guard",
        "__stack_chk_fail_local",
    }
)

# ARMv8.3-A PAC HINT encodings (nop-space instructions executable on pre-8.3 CPUs)
AARCH64_PAC_HINT_INSNS = frozenset(
    {
        0xD503233F,  # paciasp
        0xD503237F,  # pacibsp
        0xD50323BF,  # autiasp
        0xD50323FF,  # autibsp
        0xD503211F,  # pacia1716
        0xD503215F,  # pacib1716
        0xD503219F,  # autia1716
        0xD50321DF,  # autib1716
        0xD50320FF,  # xpaclri
        0xD503231F,  # paciaz
        0xD503235F,  # pacibz
        0xD503239F,  # autiaz
        0xD50323DF,  # autibz
    }
)


def _shannon_entropy(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / n
        entropy -= p * math.log2(p)
    return round(max(0.0, min(8.0, entropy)), 4)


def _read_cstr(buf: bytes, offset: int, max_len: int = 512) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    if end == -1:
        end = min(len(buf), offset + max_len)
    return buf[offset:end].decode("utf-8", errors="replace")


def _flags_str(flags: int) -> str:
    return (
        ("R" if flags & PF_R else "-")
        + ("W" if flags & PF_W else "-")
        + ("X" if flags & PF_X else "-")
    )


def _vaddr_to_offset(vaddr: int, load_segments: list[dict[str, Any]]) -> int | None:
    for seg in load_segments:
        start = seg["p_vaddr"]
        end = start + seg["p_filesz"]
        if start <= vaddr < end:
            return seg["p_offset"] + (vaddr - start)
    return None


def _parse_gnu_property_notes(
    data: bytes,
    offset: int,
    size: int,
    endian: str,
    is_64: bool,
) -> tuple[bool, bool, bool]:
    """Parse ELF note stream for AArch64 BTI/PAC GNU properties and Android pad_segment."""
    bti_note = False
    pac_note = False
    android_pad_note = False
    if offset < 0 or size <= 0 or offset >= len(data):
        return bti_note, pac_note, android_pad_note

    end = min(len(data), offset + size)
    pos = offset
    # Note alignment is 8 bytes in PT_GNU_PROPERTY on ELF64, 4 bytes in standard notes;
    # we try 4-byte alignment for note headers and check both 8/4 for property records.
    prop_align = 8 if is_64 else 4

    while pos + 12 <= end:
        namesz, descsz, ntype = struct.unpack_from(f"{endian}III", data, pos)
        pos += 12
        if namesz > 1024 or descsz > 1024 * 1024:
            break
        name_end = pos + namesz
        if name_end > end:
            break
        name = data[pos:name_end]
        # Align to 4 bytes
        desc_start = (name_end + 3) & ~3
        desc_end = desc_start + descsz
        if desc_end > end:
            break

        if name.rstrip(b"\x00") == b"Android" and ntype == NT_ANDROID_PAD_SEGMENT:
            android_pad_note = True

        if name.rstrip(b"\x00") == b"GNU" and ntype == NT_GNU_PROPERTY_TYPE_0:
            ppos = desc_start
            while ppos + 8 <= desc_end:
                pr_type, pr_datasz = struct.unpack_from(f"{endian}II", data, ppos)
                ppos += 8
                if ppos + pr_datasz > desc_end:
                    break
                if pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND and pr_datasz >= 4:
                    feat = struct.unpack_from(f"{endian}I", data, ppos)[0]
                    if feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI:
                        bti_note = True
                    if feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC:
                        pac_note = True
                ppos += pr_datasz
                ppos = (ppos + (prop_align - 1)) & ~(prop_align - 1)

        # Advance to next note (4-byte aligned, or 8-byte aligned if padding zeros follow)
        next_pos = (desc_end + 3) & ~3
        if is_64 and next_pos + 4 <= end and data[next_pos : next_pos + 4] == b"\x00\x00\x00\x00":
            aligned8 = (desc_end + 7) & ~7
            if aligned8 <= end:
                next_pos = aligned8
        if next_pos <= pos:
            break
        pos = next_pos

    return bti_note, pac_note, android_pad_note


def _scan_aarch64_bti_pac_insns(
    data: bytes,
    ranges: list[tuple[int, int]],
    endian: str,
) -> tuple[int, int]:
    """Scan bounded AArch64 executable byte ranges for BTI and PAC instructions."""
    bti_count = 0
    pac_count = 0
    scanned = 0
    fmt_char = "<I" if endian == "<" else ">I"

    for start, size in ranges:
        if scanned >= MAX_CODE_SCAN_BYTES:
            break
        if start < 0 or size <= 0 or start >= len(data):
            continue
        take = min(size, len(data) - start, MAX_CODE_SCAN_BYTES - scanned)
        take -= take % 4
        if take <= 0:
            continue
        mv = memoryview(data)[start : start + take]
        for (insn,) in struct.iter_unpack(fmt_char, mv):
            # BTI / BTI c / BTI j / BTI jc: 0xD503241F with bits [7:6] varying
            if (insn & 0xFFFFFF3F) == 0xD503241F:
                bti_count += 1
            elif insn in AARCH64_PAC_HINT_INSNS or (insn & 0xFFFFFC00) == 0xDAC10000:
                pac_count += 1
        scanned += take

    return bti_count, pac_count


def _grade_from_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def audit_elf_bytes(data: bytes, path: str = "<memory>") -> dict[str, Any]:
    """Audit ELF64/ELF32 binary bytes for hardening and Android 16 16 KiB readiness."""
    size_bytes = len(data)
    if size_bytes < 52 or data[:4] != ELF_MAGIC:
        return {
            "path": str(path),
            "size_bytes": size_bytes,
            "is_elf": False,
            "reason": "Not an ELF binary (missing 7F 45 4C 46 magic)",
            "findings": [],
        }

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {
            "path": str(path),
            "size_bytes": size_bytes,
            "is_elf": False,
            "reason": f"Unsupported ELF class={ei_class} data={ei_data}",
            "findings": [],
        }

    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    min_ehdr = 64 if is_64 else 52
    if size_bytes < min_ehdr:
        return {
            "path": str(path),
            "size_bytes": size_bytes,
            "is_elf": False,
            "reason": "Truncated ELF header",
            "findings": [],
        }

    if is_64:
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
    else:
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)

    arch = EM_NAMES.get(e_machine, f"e_machine=0x{e_machine:x}")
    elf_type = ET_NAMES.get(e_type, f"e_type={e_type}")

    # Parse Program Headers
    load_segments: list[dict[str, Any]] = []
    has_relro = False
    has_interp = False
    gnu_stack_present = False
    gnu_stack_exec = False
    pt_dynamic_range: tuple[int, int] | None = None
    note_ranges: list[tuple[int, int]] = []
    exec_load_ranges: list[tuple[int, int]] = []

    ph_min_size = 56 if is_64 else 32
    if e_phoff > 0 and e_phnum > 0 and e_phentsize >= ph_min_size:
        max_ph = min(e_phnum, 4096)
        for idx in range(max_ph):
            off = e_phoff + idx * e_phentsize
            if off + ph_min_size > size_bytes:
                break
            if is_64:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                    f"{endian}IIQQQQQQ", data, off
                )
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                    f"{endian}IIIIIIII", data, off
                )

            if p_type == PT_LOAD:
                load_segments.append(
                    {
                        "index": len(load_segments),
                        "flags": _flags_str(p_flags),
                        "p_offset": p_offset,
                        "p_vaddr": p_vaddr,
                        "p_filesz": p_filesz,
                        "p_memsz": p_memsz,
                        "p_align": p_align,
                        "aligned_16k": p_align >= PAGE_16K,
                    }
                )
                if p_flags & PF_X:
                    exec_load_ranges.append((p_offset, p_filesz))
            elif p_type == PT_GNU_RELRO:
                has_relro = True
            elif p_type == PT_GNU_STACK:
                gnu_stack_present = True
                if p_flags & PF_X:
                    gnu_stack_exec = True
            elif p_type == PT_INTERP:
                has_interp = True
            elif p_type == PT_DYNAMIC:
                pt_dynamic_range = (p_offset, p_filesz)
            elif p_type in (PT_NOTE, PT_GNU_PROPERTY):
                note_ranges.append((p_offset, p_filesz))

    # Parse Section Headers
    sections_raw: list[dict[str, Any]] = []
    sh_min_size = 64 if is_64 else 40
    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= sh_min_size:
        max_sh = min(e_shnum, 8192)
        for idx in range(max_sh):
            off = e_shoff + idx * e_shentsize
            if off + sh_min_size > size_bytes:
                break
            if is_64:
                (
                    sh_name,
                    sh_type,
                    sh_flags,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    _sh_info,
                    _sh_addralign,
                    sh_entsize,
                ) = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, off)
            else:
                (
                    sh_name,
                    sh_type,
                    sh_flags,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    _sh_info,
                    _sh_addralign,
                    sh_entsize,
                ) = struct.unpack_from(f"{endian}IIIIIIIIII", data, off)
            sections_raw.append(
                {
                    "index": idx,
                    "name_off": sh_name,
                    "type": sh_type,
                    "flags": sh_flags,
                    "addr": sh_addr,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "entsize": sh_entsize,
                    "name": "",
                }
            )

        if 0 <= e_shstrndx < len(sections_raw):
            shstr = sections_raw[e_shstrndx]
            if shstr["offset"] < size_bytes and shstr["size"] > 0:
                shstr_bytes = data[shstr["offset"] : min(size_bytes, shstr["offset"] + shstr["size"])]
                for sec in sections_raw:
                    sec["name"] = _read_cstr(shstr_bytes, sec["name_off"])

    # Parse Dynamic entries (DT_NEEDED, BIND_NOW, FLAGS, FLAGS_1, RPATH/RUNPATH)
    bind_now = False
    df_1_pie = False
    needed: list[str] = []
    rpath_entries: list[str] = []
    dyn_entries: list[tuple[int, int]] = []
    dynstr_bytes = b""

    dyn_sec = next((s for s in sections_raw if s["type"] == SHT_DYNAMIC), None)
    if dyn_sec is not None and dyn_sec["offset"] < size_bytes and dyn_sec["size"] > 0:
        ent_sz = dyn_sec["entsize"] or (16 if is_64 else 8)
        d_end = min(size_bytes, dyn_sec["offset"] + dyn_sec["size"])
        if 0 <= dyn_sec["link"] < len(sections_raw):
            str_sec = sections_raw[dyn_sec["link"]]
            if str_sec["offset"] < size_bytes and str_sec["size"] > 0:
                dynstr_bytes = data[str_sec["offset"] : min(size_bytes, str_sec["offset"] + str_sec["size"])]
        pos = dyn_sec["offset"]
        step = 16 if is_64 else 8
        if ent_sz >= step:
            while pos + step <= d_end:
                d_tag, d_val = struct.unpack_from(f"{endian}{'QQ' if is_64 else 'II'}", data, pos)
                pos += ent_sz
                if d_tag == DT_NULL:
                    break
                dyn_entries.append((d_tag, d_val))
    elif pt_dynamic_range is not None:
        d_off, d_sz = pt_dynamic_range
        d_end = min(size_bytes, d_off + d_sz)
        step = 16 if is_64 else 8
        pos = d_off
        strtab_vaddr: int | None = None
        strtab_sz: int | None = None
        while pos + step <= d_end:
            d_tag, d_val = struct.unpack_from(f"{endian}{'QQ' if is_64 else 'II'}", data, pos)
            pos += step
            if d_tag == DT_NULL:
                break
            dyn_entries.append((d_tag, d_val))
            if d_tag == DT_STRTAB:
                strtab_vaddr = d_val
            elif d_tag == DT_STRSZ:
                strtab_sz = d_val
        if strtab_vaddr is not None:
            str_off = _vaddr_to_offset(strtab_vaddr, load_segments)
            if str_off is not None and str_off < size_bytes:
                span = min(strtab_sz or 65536, size_bytes - str_off, 4 * 1024 * 1024)
                dynstr_bytes = data[str_off : str_off + span]

    for d_tag, d_val in dyn_entries:
        if d_tag == DT_BIND_NOW:
            bind_now = True
        elif d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
            bind_now = True
        elif d_tag == DT_FLAGS_1:
            if d_val & DF_1_NOW:
                bind_now = True
            if d_val & DF_1_PIE:
                df_1_pie = True
        elif d_tag == DT_NEEDED and dynstr_bytes:
            lib = _read_cstr(dynstr_bytes, d_val)
            if lib:
                needed.append(lib)
        elif d_tag in (DT_RPATH, DT_RUNPATH) and dynstr_bytes:
            rp = _read_cstr(dynstr_bytes, d_val)
            if rp:
                rpath_entries.extend(rp.split(":"))

    # Parse Symbols for Stack Canary & Stripped status
    canary_found = False
    has_symtab = False
    has_debug_info = False
    has_android_pad_note = False
    exec_section_ranges: list[tuple[int, int]] = []
    section_entropies: list[dict[str, Any]] = []

    for sec in sections_raw:
        sname = sec["name"]
        if sec["type"] == SHT_SYMTAB or sname == ".symtab":
            has_symtab = True
        if sname in (".debug_info", ".zdebug_info"):
            has_debug_info = True
        if sname == ".note.android.pad_segment":
            has_android_pad_note = True
        if sec["type"] == SHT_NOTE or sname in (".note.gnu.property", ".note.android.pad_segment"):
            note_ranges.append((sec["offset"], sec["size"]))
        if (sec["flags"] & SHF_EXECINSTR) and sec["size"] > 0 and sec["offset"] < size_bytes:
            exec_section_ranges.append((sec["offset"], sec["size"]))

        if sec["type"] in (SHT_SYMTAB, SHT_DYNSYM) and sec["size"] > 0 and not canary_found:
            ent_sz = sec["entsize"] or (24 if is_64 else 16)
            if 0 <= sec["link"] < len(sections_raw) and ent_sz >= 16:
                st_sec = sections_raw[sec["link"]]
                if st_sec["offset"] < size_bytes and st_sec["size"] > 0:
                    st_bytes = data[st_sec["offset"] : min(size_bytes, st_sec["offset"] + st_sec["size"])]
                    sym_count = min(sec["size"] // ent_sz, MAX_SYMBOLS_SCAN)
                    base = sec["offset"]
                    for sidx in range(sym_count):
                        soff = base + sidx * ent_sz
                        if soff + 4 > size_bytes:
                            break
                        st_name = struct.unpack_from(f"{endian}I", data, soff)[0]
                        if st_name == 0 or st_name >= len(st_bytes):
                            continue
                        sym_name = _read_cstr(st_bytes, st_name, max_len=128)
                        base_sym = sym_name.split("@", 1)[0]
                        if base_sym in CANARY_SYMBOLS:
                            canary_found = True
                            break

        if sec["type"] == SHT_PROGBITS and sec["size"] > 0 and sec["offset"] < size_bytes:
            sample_sz = min(sec["size"], size_bytes - sec["offset"], MAX_SECTION_ENTROPY_SAMPLE)
            ent = _shannon_entropy(data[sec["offset"] : sec["offset"] + sample_sz])
            section_entropies.append(
                {
                    "name": sname or f"sec_{sec['index']}",
                    "size": sec["size"],
                    "executable": bool(sec["flags"] & SHF_EXECINSTR),
                    "entropy": ent,
                }
            )

    # Fallback canary check on .dynstr when section headers are stripped
    if not canary_found and dynstr_bytes:
        for csym in CANARY_SYMBOLS:
            if (csym.encode("ascii") + b"\x00") in dynstr_bytes:
                canary_found = True
                break

    # GNU Property notes (BTI/PAC) & Android pad_segment note
    bti_note = False
    pac_note = False
    seen_note_ranges: set[tuple[int, int]] = set()
    for n_off, n_sz in note_ranges:
        key = (n_off, n_sz)
        if key in seen_note_ranges:
            continue
        seen_note_ranges.add(key)
        b_n, p_n, pad_n = _parse_gnu_property_notes(data, n_off, n_sz, endian, is_64)
        bti_note = bti_note or b_n
        pac_note = pac_note or p_n
        has_android_pad_note = has_android_pad_note or pad_n

    # AArch64 BTI/PAC instruction scan
    bti_insns = 0
    pac_insns = 0
    if e_machine == 183:
        code_ranges = exec_section_ranges if exec_section_ranges else exec_load_ranges
        bti_insns, pac_insns = _scan_aarch64_bti_pac_insns(data, code_ranges, endian)

    # Hardening attributes
    is_shared_lib = e_type == 3 and (str(path).endswith(".so") or ".so." in os.path.basename(str(path))) and not has_interp and not df_1_pie
    pie = e_type == 3
    if not has_relro:
        relro = "none"
    elif bind_now:
        relro = "full"
    else:
        relro = "partial"

    if gnu_stack_present:
        nx = not gnu_stack_exec
    else:
        # On AArch64 Linux/Android, absent PT_GNU_STACK defaults to non-executable stack.
        nx = e_machine == 183

    bti = bti_note or bti_insns > 0
    pac = pac_note or pac_insns > 0
    stripped = not has_symtab

    min_load_align = min((s["p_align"] for s in load_segments), default=0)
    page_16k_ready = bool(load_segments) and all(s["p_align"] >= PAGE_16K for s in load_segments)
    misaligned_segments = [s for s in load_segments if not s["aligned_16k"]]

    max_entropy = max((s["entropy"] for s in section_entropies), default=0.0)
    high_entropy_sections = [s for s in section_entropies if s["entropy"] >= HIGH_ENTROPY_THRESHOLD]

    # Scoring & structured findings
    score = 100
    findings: list[dict[str, Any]] = []
    target_str = str(path)

    if e_type == 2:
        score -= 25
        findings.append(
            {
                "rule_id": "AVF-ELF-001",
                "severity": "HIGH",
                "category": "elf-hardening",
                "target": target_str,
                "title": "Non-PIE ELF executable (ET_EXEC)",
                "detail": (
                    f"{target_str} is compiled as a fixed-address ET_EXEC binary (PIE=False), "
                    "preventing full ASLR randomization."
                ),
                "remediation": "Rebuild with -fPIE -pie (and -Wl,-z,relro,-z,now).",
            }
        )

    if relro == "none":
        score -= 15
        findings.append(
            {
                "rule_id": "AVF-ELF-002",
                "severity": "HIGH",
                "category": "elf-hardening",
                "target": target_str,
                "title": "Missing RELRO protection",
                "detail": f"{target_str} has no PT_GNU_RELRO segment; GOT entries remain writable at runtime.",
                "remediation": "Link with -Wl,-z,relro,-z,now for Full RELRO.",
            }
        )
    elif relro == "partial":
        score -= 8
        findings.append(
            {
                "rule_id": "AVF-ELF-002",
                "severity": "MEDIUM",
                "category": "elf-hardening",
                "target": target_str,
                "title": "Partial RELRO (missing BIND_NOW)",
                "detail": (
                    f"{target_str} has PT_GNU_RELRO without DT_BIND_NOW/DF_1_NOW "
                    "(or is statically linked without immediate relocation binding)."
                ),
                "remediation": "Link with -Wl,-z,relro,-z,now to enable Full RELRO.",
            }
        )

    if not nx:
        score -= 20
        findings.append(
            {
                "rule_id": "AVF-ELF-003",
                "severity": "HIGH",
                "category": "elf-hardening",
                "target": target_str,
                "title": "Executable stack (NX disabled)",
                "detail": f"{target_str} marks PT_GNU_STACK executable (PF_X) or lacks non-exec stack protection.",
                "remediation": "Link with -Wl,-z,noexecstack and ensure assembly objects declare .note.GNU-stack.",
            }
        )

    if not canary_found:
        score -= 12
        findings.append(
            {
                "rule_id": "AVF-ELF-004",
                "severity": "MEDIUM",
                "category": "elf-hardening",
                "target": target_str,
                "title": "Stack canary symbols not detected",
                "detail": (
                    f"{target_str} does not reference __stack_chk_fail / __stack_chk_guard "
                    "in its symbol tables."
                ),
                "remediation": "Compile with -fstack-protector-strong.",
            }
        )

    if not page_16k_ready:
        sev = "HIGH" if e_machine == 183 else "MEDIUM"
        score -= 15
        findings.append(
            {
                "rule_id": "AVF-ELF-005",
                "severity": sev,
                "category": "android-16k",
                "target": target_str,
                "title": "Not ready for Android 16 16 KiB page size",
                "detail": (
                    f"{target_str} has {len(misaligned_segments)} PT_LOAD segment(s) with p_align < 0x4000 "
                    f"(min p_align=0x{min_load_align:x}). Android 16 16 KiB devices require >= 0x4000."
                ),
                "remediation": "Rebuild with NDK r28+ or linker flag -Wl,-z,max-page-size=16384.",
            }
        )

    if e_machine == 183:
        if not bti and not pac:
            score -= 8
            findings.append(
                {
                    "rule_id": "AVF-ELF-006",
                    "severity": "LOW",
                    "category": "arm64-cfi",
                    "target": target_str,
                    "title": "ARM64 BTI and PAC hardening absent",
                    "detail": (
                        f"{target_str} lacks both GNU_PROPERTY_AARCH64_FEATURE_1_AND (BTI/PAC) "
                        "and BTI/PAC instruction markers."
                    ),
                    "remediation": "Compile ARM64 targets with -mbranch-protection=standard.",
                }
            )
        elif not bti or not pac:
            missing = "BTI" if not bti else "PAC"
            score -= 4
            findings.append(
                {
                    "rule_id": "AVF-ELF-006",
                    "severity": "LOW",
                    "category": "arm64-cfi",
                    "target": target_str,
                    "title": f"ARM64 {missing} hardening absent",
                    "detail": f"{target_str} has BTI={bti} (note={bti_note}, insns={bti_insns}) and PAC={pac} (note={pac_note}, insns={pac_insns}).",
                    "remediation": "Compile ARM64 targets with -mbranch-protection=standard for both BTI and PAC.",
                }
            )

    if has_debug_info:
        score -= 3
        findings.append(
            {
                "rule_id": "AVF-ELF-007",
                "severity": "LOW",
                "category": "elf-hygiene",
                "target": target_str,
                "title": "Unstripped DWARF debug_info present",
                "detail": f"{target_str} ships with .debug_info/.zdebug_info sections, inflating binary footprint and exposing internals.",
                "remediation": "Strip production binaries or split debug symbols with objcopy --only-keep-debug.",
            }
        )

    insecure_rpaths = [
        rp for rp in rpath_entries if rp == "" or rp == "." or rp.startswith("./") or rp.startswith("/tmp") or (not rp.startswith("/") and not rp.startswith("$ORIGIN"))
    ]
    if insecure_rpaths:
        score -= 10
        findings.append(
            {
                "rule_id": "AVF-ELF-009",
                "severity": "MEDIUM",
                "category": "elf-hardening",
                "target": target_str,
                "title": "Insecure DT_RPATH / DT_RUNPATH entry",
                "detail": f"{target_str} contains risky library search paths: {insecure_rpaths}.",
                "remediation": "Remove relative or world-writable RPATH/RUNPATH entries.",
            }
        )

    exec_hi_ent = [s for s in high_entropy_sections if s["executable"]]
    if exec_hi_ent:
        score -= 5
        names = ", ".join(f"{s['name']}({s['entropy']:.2f})" for s in exec_hi_ent[:4])
        findings.append(
            {
                "rule_id": "AVF-ELF-008",
                "severity": "LOW",
                "category": "elf-entropy",
                "target": target_str,
                "title": "High-entropy executable section detected",
                "detail": f"{target_str} has executable section(s) >= {HIGH_ENTROPY_THRESHOLD} bits/byte: {names}.",
                "remediation": "Verify binary is not unexpectedly packed or obfuscated.",
            }
        )

    score = max(0, min(100, score))
    grade = _grade_from_score(score)

    return {
        "path": target_str,
        "size_bytes": size_bytes,
        "is_elf": True,
        "elf_class": "ELF64" if is_64 else "ELF32",
        "endianness": "little" if endian == "<" else "big",
        "elf_type": elf_type,
        "arch": arch,
        "e_machine": e_machine,
        "e_entry": f"0x{e_entry:x}",
        "is_shared_library": is_shared_lib,
        "static_linked": not has_interp and not needed and pt_dynamic_range is None,
        "hardening": {
            "pie": pie,
            "relro": relro,
            "nx": nx,
            "gnu_stack_present": gnu_stack_present,
            "canary": canary_found,
            "bti": bti,
            "bti_note": bti_note,
            "bti_insns": bti_insns,
            "pac": pac,
            "pac_note": pac_note,
            "pac_insns": pac_insns,
            "stripped": stripped,
            "debug_info": has_debug_info,
        },
        "android_16k": {
            "page_16k_ready": page_16k_ready,
            "min_pt_load_align": min_load_align,
            "min_pt_load_align_hex": f"0x{min_load_align:x}",
            "pt_load_count": len(load_segments),
            "misaligned_count": len(misaligned_segments),
            "has_android_pad_segment_note": has_android_pad_note,
            "pt_load_segments": load_segments,
        },
        "dynamic": {
            "dt_needed": needed,
            "rpath_runpath": rpath_entries,
        },
        "entropy": {
            "max_section_entropy": max_entropy,
            "high_entropy_threshold": HIGH_ENTROPY_THRESHOLD,
            "high_entropy_sections": high_entropy_sections,
            "sections": section_entropies[:32],
        },
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_elf_file(path: str | os.PathLike[str], max_bytes: int = 128 * 1024 * 1024) -> dict[str, Any]:
    """Read and audit an ELF file from disk with bounded read protection."""
    p = Path(path)
    if not p.exists():
        return {
            "path": str(p),
            "size_bytes": 0,
            "is_elf": False,
            "reason": "File does not exist",
            "findings": [],
        }
    if not p.is_file():
        return {
            "path": str(p),
            "size_bytes": 0,
            "is_elf": False,
            "reason": "Not a regular file",
            "findings": [],
        }
    try:
        st_size = p.stat().st_size
        if st_size > max_bytes:
            return {
                "path": str(p),
                "size_bytes": st_size,
                "is_elf": False,
                "reason": f"File exceeds max_bytes limit ({st_size} > {max_bytes})",
                "findings": [],
            }
        raw = p.read_bytes()
    except OSError as exc:
        return {
            "path": str(p),
            "size_bytes": 0,
            "is_elf": False,
            "reason": f"Unreadable file: {exc}",
            "findings": [],
        }
    return audit_elf_bytes(raw, path=str(p))
