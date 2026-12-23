"""Command-line interface for avf-doctor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .apk_audit import audit_apk_file
from .avf_probe import (
    collect_adb_posture,
    scan_avf_environment,
    scan_mountinfo_virtiofs,
    scan_virtio_devices,
)
from .elf_audit import audit_elf_file
from .report import (
    SEVERITY_ORDER,
    attach_merkle_receipt,
    to_json,
    to_markdown,
    to_sarif,
    to_terminal,
)


def _add_common_output_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit canonical JSON report to stdout")
    parser.add_argument("--sarif", metavar="FILE", help="Write OASIS SARIF 2.1.0 report to FILE")
    parser.add_argument("--md", metavar="FILE", help="Write Markdown audit blueprint to FILE")
    parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color codes in terminal output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="avf-doctor",
        description="Zero-dependency Android 16 Linux Terminal (AVF) & 16 KiB ARM64 ELF/APK Hardening Auditor",
    )
    parser.add_argument("--version", action="version", version=f"avf-doctor {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Audit local AVF Linux VM environment, VirtIO, and guest ELF binaries")
    p_scan.add_argument("--root", default="/", help="Root filesystem path to inspect (default: /)")
    p_scan.add_argument("--sysfs", default="/sys", help="Sysfs path (default: /sys)")
    p_scan.add_argument("--proc", default="/proc", help="Procfs path (default: /proc)")
    p_scan.add_argument("--bin-dir", action="append", default=None, help="Additional/override binary directory to audit")
    _add_common_output_flags(p_scan)

    p_elf = sub.add_parser("elf", help="Audit one or more ELF binaries or directories")
    p_elf.add_argument("paths", nargs="+", help="ELF binary paths (or directories of binaries)")
    _add_common_output_flags(p_elf)

    p_apk = sub.add_parser("apk", help="Audit one or more Android APK packages")
    p_apk.add_argument("apks", nargs="+", help="APK file path(s)")
    _add_common_output_flags(p_apk)

    p_virtio = sub.add_parser("virtio", help="Decode VirtIO device topology and virtiofs mounts")
    p_virtio.add_argument("--sysfs", default="/sys", help="Sysfs path (default: /sys)")
    p_virtio.add_argument("--proc", default="/proc", help="Procfs path (default: /proc)")
    _add_common_output_flags(p_virtio)

    p_adb = sub.add_parser("adb", help="Collect read-only Android host security posture via ADB")
    p_adb.add_argument("--serial", default=None, help="Specific ADB device serial")
    _add_common_output_flags(p_adb)

    return parser


def _expand_elf_paths(raw_paths: Sequence[str]) -> list[Path]:
    expanded: list[Path] = []
    for item in raw_paths:
        p = Path(item)
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.is_file():
                    expanded.append(child)
        else:
            expanded.append(p)
    return expanded


def _should_fail(report: dict, fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER[fail_on]
    for f in report.get("findings", []):
        sev = SEVERITY_ORDER.get(str(f.get("severity", "INFO")).upper(), 0)
        if sev >= threshold:
            return True
    return False


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        raw_report = scan_avf_environment(
            root_dir=args.root,
            sysfs_dir=args.sysfs,
            proc_dir=args.proc,
            bin_dirs=args.bin_dir,
        )
    elif args.command == "elf":
        targets = _expand_elf_paths(args.paths)
        results = [audit_elf_file(p) for p in targets]
        findings = []
        for r in results:
            findings.extend(r.get("findings", []))
        raw_report = {
            "scan_type": "elf-audit",
            "elf_results": results,
            "findings": findings,
        }
    elif args.command == "apk":
        results = [audit_apk_file(p) for p in args.apks]
        findings = []
        for r in results:
            findings.extend(r.get("findings", []))
        raw_report = {
            "scan_type": "apk-audit",
            "apk_results": results,
            "findings": findings,
        }
    elif args.command == "virtio":
        virtio = scan_virtio_devices(args.sysfs)
        mounts, mount_findings = scan_mountinfo_virtiofs(args.proc)
        raw_report = {
            "scan_type": "virtio",
            "virtio": virtio,
            "virtiofs_mounts": mounts,
            "findings": mount_findings,
        }
    elif args.command == "adb":
        raw_report = collect_adb_posture(serial=args.serial)
    else:
        parser.error(f"Unknown command: {args.command}")
        return 2

    report = attach_merkle_receipt(raw_report)

    if args.sarif:
        sarif_doc = to_sarif(report)
        Path(args.sarif).write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.md:
        Path(args.md).write_text(to_markdown(report) + "\n", encoding="utf-8")

    if args.as_json:
        print(to_json(report))
    else:
        no_color = args.no_color or not sys.stdout.isatty()
        print(to_terminal(report, no_color=no_color))

    return 2 if _should_fail(report, args.fail_on) else 0
