"""Report formatters: canonical JSON + SHA-384 Merkle receipt, SARIF 2.1.0, Markdown, ANSI terminal."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any

from . import __version__

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/Nicholas-Michael-Kloster/avf-doctor"

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def canonical_json_bytes(obj: Any) -> bytes:
    """Return deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def compute_merkle_receipt(payload: dict[str, Any]) -> dict[str, Any]:
    """Compute a deterministic SHA-384 Merkle tree receipt over top-level payload sections."""
    clean = {k: v for k, v in payload.items() if k != "merkle_receipt"}
    leaves: list[dict[str, str]] = []
    leaf_digests: list[bytes] = []

    for key in sorted(clean.keys()):
        raw = canonical_json_bytes({key: clean[key]})
        # Domain-separated leaf hash (0x00 || data)
        digest = hashlib.sha384(b"\x00" + raw).digest()
        leaf_digests.append(digest)
        leaves.append({"section": key, "sha384": digest.hex()})

    if not leaf_digests:
        root_hex = _sha384_hex(b"\x00")
    else:
        level = leaf_digests
        while len(level) > 1:
            nxt: list[bytes] = []
            for idx in range(0, len(level), 2):
                left = level[idx]
                right = level[idx + 1] if idx + 1 < len(level) else left
                # Domain-separated internal node hash (0x01 || left || right)
                nxt.append(hashlib.sha384(b"\x01" + left + right).digest())
            level = nxt
        root_hex = level[0].hex()

    return {
        "algorithm": "SHA-384",
        "merkle_root_sha384": root_hex,
        "canonical_sha384": _sha384_hex(canonical_json_bytes(clean)),
        "leaf_count": len(leaves),
        "leaves": leaves,
    }


def attach_merkle_receipt(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of payload with summary counts and deterministic SHA-384 Merkle receipt."""
    out = dict(payload)
    out.pop("merkle_receipt", None)
    findings = list(out.get("findings", []))
    sev_counts = Counter(f.get("severity", "INFO") for f in findings)
    out["tool"] = {"name": "avf-doctor", "version": __version__}
    out["summary"] = {
        "total_findings": len(findings),
        "by_severity": {
            sev: sev_counts.get(sev, 0)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        },
    }
    out["merkle_receipt"] = compute_merkle_receipt(out)
    return out


def to_json(report: dict[str, Any], *, indent: int = 2) -> str:
    """Serialize report with SHA-384 Merkle receipt to pretty JSON."""
    stamped = report if "merkle_receipt" in report else attach_merkle_receipt(report)
    return json.dumps(stamped, indent=indent, sort_keys=True, ensure_ascii=False)


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Convert an avf-doctor report into an OASIS SARIF 2.1.0 dictionary."""
    stamped = report if "merkle_receipt" in report else attach_merkle_receipt(report)
    findings = stamped.get("findings", [])

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rule_id = str(f.get("rule_id", "AVF-GEN-000"))
        severity = str(f.get("severity", "INFO")).upper()
        level = SARIF_LEVEL_MAP.get(severity, "note")
        title = str(f.get("title", rule_id))
        detail = str(f.get("detail", title))
        remediation = str(f.get("remediation", ""))
        target = str(f.get("target", "avf://environment"))
        category = str(f.get("category", "avf-audit"))

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": title},
                "fullDescription": {"text": remediation or title},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": ["security", "android-avf", category]},
            }

        fp_seed = f"{rule_id}|{target}|{title}".encode("utf-8")
        fingerprint = hashlib.sha256(fp_seed).hexdigest()[:32]
        uri = target.lstrip("/") if target.startswith("/") else target

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title}: {detail}" + (f" Remediation: {remediation}" if remediation else "")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri or "environment"},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                "properties": {"severity": severity, "category": category},
            }
        )

    receipt = stamped["merkle_receipt"]
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "avf-doctor",
                        "version": __version__,
                        "informationUri": TOOL_INFO_URI,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id.keys())],
                    }
                },
                "results": results,
                "properties": {
                    "merkle_root_sha384": receipt["merkle_root_sha384"],
                    "canonical_sha384": receipt["canonical_sha384"],
                },
            }
        ],
    }


def to_markdown(report: dict[str, Any]) -> str:
    """Render report as a clean GitHub-flavored Markdown audit blueprint."""
    stamped = report if "merkle_receipt" in report else attach_merkle_receipt(report)
    lines: list[str] = [
        f"# avf-doctor Security & Hardening Report (`v{__version__}`)",
        "",
    ]

    summary = stamped.get("summary", {})
    sev = summary.get("by_severity", {})
    lines.extend(
        [
            "## Summary",
            "",
            f"- **Scan Type:** `{stamped.get('scan_type', 'audit')}`",
            f"- **Total Findings:** `{summary.get('total_findings', 0)}` "
            f"(CRITICAL: {sev.get('CRITICAL', 0)}, HIGH: {sev.get('HIGH', 0)}, "
            f"MEDIUM: {sev.get('MEDIUM', 0)}, LOW: {sev.get('LOW', 0)}, INFO: {sev.get('INFO', 0)})",
            f"- **SHA-384 Merkle Root:** `{stamped['merkle_receipt']['merkle_root_sha384']}`",
            "",
        ]
    )

    if "environment" in stamped:
        env = stamped["environment"]
        cpu = stamped.get("cpu", {})
        cluster_str = ", ".join(f"{c['count']}x {c['core']}" for c in cpu.get("clusters", [])) or "unknown"
        lines.extend(
            [
                "## Environment",
                "",
                "| Field | Value |",
                "|---|---|",
                f"| OS | {env.get('os_pretty_name', 'Unknown')} |",
                f"| Kernel | `{env.get('kernel_release', '')}` ({env.get('machine', '')}) |",
                f"| Guest Page Size | `{env.get('guest_page_size', 4096)}` bytes |",
                f"| CPU Clusters ({cpu.get('core_count', 0)} cores) | {cluster_str} |",
                f"| VirtIO Devices | `{stamped.get('virtio', {}).get('device_count', 0)}` |",
                f"| Systemd Autostart Units | `{stamped.get('systemd', {}).get('autostart_count', 0)}` "
                f"(deduped: `{stamped.get('systemd', {}).get('merged_usr_deduplicated', 0)}`) |",
                "",
            ]
        )

    elf_list = stamped.get("binaries_audited") or stamped.get("elf_results") or []
    if elf_list:
        lines.extend(
            [
                "## ELF Hardening & Android 16 (16 KiB) Matrix",
                "",
                "| Binary | Arch | PIE | RELRO | NX | Canary | BTI/PAC | 16 KiB | Score |",
                "|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for e in elf_list:
            if not e.get("is_elf"):
                lines.append(f"| `{e.get('path')}` | non-ELF | - | - | - | - | - | - | - |")
                continue
            h = e["hardening"]
            a16 = e["android_16k"]
            lines.append(
                f"| `{e['path']}` | {e['arch']} | {'yes' if h['pie'] else '**NO**'} | {h['relro']} | "
                f"{'yes' if h['nx'] else '**NO**'} | {'yes' if h['canary'] else 'no'} | "
                f"{'Y' if h['bti'] else '-'}/{'Y' if h['pac'] else '-'} | "
                f"{'yes' if a16['page_16k_ready'] else '**NO**'} (`{a16['min_pt_load_align_hex']}`) | "
                f"`{e['score']}` ({e['grade']}) |"
            )
        lines.append("")

    if "virtio" in stamped and stamped["virtio"].get("devices"):
        lines.extend(
            [
                "## VirtIO Topology",
                "",
                "| Device | Type | ID | Driver |",
                "|---|---|---|---|",
            ]
        )
        for d in stamped["virtio"]["devices"]:
            lines.append(f"| `{d['device']}` | {d['slug']} ({d['label']}) | `{d['device_id_hex']}` | `{d['driver'] or '-'}` |")
        lines.append("")

    findings = stamped.get("findings", [])
    lines.extend(["## Findings", ""])
    if not findings:
        lines.append("No findings reported.")
    else:
        lines.extend(
            [
                "| Severity | Rule | Target | Finding |",
                "|---|---|---|---|",
            ]
        )
        for f in findings:
            lines.append(
                f"| **{f['severity']}** | `{f['rule_id']}` | `{f['target']}` | {f['title']}: {f['detail']} |"
            )
    lines.append("")
    return "\n".join(lines)


def to_terminal(report: dict[str, Any], *, no_color: bool = False) -> str:
    """Render a concise, readable terminal audit summary."""
    stamped = report if "merkle_receipt" in report else attach_merkle_receipt(report)

    def _c(code: str, text: str) -> str:
        if no_color:
            return text
        return f"\033[{code}m{text}\033[0m"

    sev_color = {
        "CRITICAL": "1;31",
        "HIGH": "31",
        "MEDIUM": "33",
        "LOW": "36",
        "INFO": "90",
    }

    out: list[str] = []
    out.append(_c("1;36", f"═══ avf-doctor v{__version__} ({stamped.get('scan_type', 'audit')}) ═══"))

    if "environment" in stamped:
        env = stamped["environment"]
        cpu = stamped.get("cpu", {})
        clusters = ", ".join(f"{c['count']}x {c['core']}" for c in cpu.get("clusters", [])) or "unknown"
        out.append(f"OS      : {env.get('os_pretty_name', 'Unknown')} | Kernel: {env.get('kernel_release', '')} ({env.get('machine', '')})")
        out.append(f"CPU     : {cpu.get('core_count', 0)} cores [{clusters}] | PageSize: {env.get('guest_page_size', 4096)} B")
        v = stamped.get("virtio", {})
        out.append(
            f"VirtIO  : {v.get('device_count', 0)} devices | AVF guest={v.get('likely_avf_guest', False)} | "
            f"Systemd autostart={stamped.get('systemd', {}).get('autostart_count', 0)}"
        )

    if stamped.get("scan_type") == "virtio" and "virtio" in stamped:
        v = stamped["virtio"]
        out.append(f"VirtIO  : {v.get('device_count', 0)} devices (AVF guest={v.get('likely_avf_guest', False)})")
        for d in v.get("devices", []):
            out.append(f"  - {d['device']:<9} {d['slug']:<16} id={d['device_id_hex']} driver={d['driver'] or '-'}")

    elf_list = stamped.get("binaries_audited") or stamped.get("elf_results") or []
    if elf_list:
        out.append(_c("1", "\nELF Hardening & 16 KiB Alignment:"))
        for e in elf_list:
            if not e.get("is_elf"):
                out.append(f"  [SKIP] {e.get('path')} ({e.get('reason')})")
                continue
            h = e["hardening"]
            a16 = e["android_16k"]
            pie_s = _c("32", "PIE") if h["pie"] else _c("1;31", "NO-PIE")
            p16_s = _c("32", "16K-OK") if a16["page_16k_ready"] else _c("1;31", f"4K({a16['min_pt_load_align_hex']})")
            out.append(
                f"  [{e['grade']}:{e['score']:>3}] {e['path']} ({e['arch']}) | "
                f"{pie_s} RELRO={h['relro']} NX={'Y' if h['nx'] else 'N'} "
                f"Canary={'Y' if h['canary'] else 'N'} BTI={'Y' if h['bti'] else 'N'} "
                f"PAC={'Y' if h['pac'] else 'N'} {p16_s}"
            )

    apk_list = stamped.get("apk_results") or []
    if apk_list:
        out.append(_c("1", "\nAPK Hardening & Signing:"))
        for a in apk_list:
            if not a.get("is_apk"):
                out.append(f"  [SKIP] {a.get('path')} ({a.get('reason')})")
                continue
            sig = a["signing"]
            schemes = [k for k in ("v1", "v2", "v3", "v3_1") if sig.get(k)]
            out.append(
                f"  [{a['grade']}:{a['score']:>3}] {a['path']} | schemes={','.join(schemes) or 'NONE'} "
                f"| ABIs={','.join(a['abis']) or 'none'} | 16K-ready={a['android_16k']['page_16k_ready']}"
            )

    if stamped.get("scan_type") == "adb-posture":
        if not stamped.get("connected"):
            out.append(f"ADB     : {stamped.get('reason', 'Not connected')}")
        else:
            hp = stamped.get("host_posture", {})
            out.append(
                f"ADB     : {hp.get('model')} ({hp.get('device')}) Android {hp.get('android_release')} "
                f"patch={hp.get('security_patch')} SELinux={hp.get('selinux')} PageSize={hp.get('host_page_size')}"
            )

    findings = stamped.get("findings", [])
    sev = stamped["summary"]["by_severity"]
    out.append(
        _c(
            "1",
            f"\nFindings ({len(findings)}): CRIT={sev['CRITICAL']} HIGH={sev['HIGH']} "
            f"MED={sev['MEDIUM']} LOW={sev['LOW']} INFO={sev['INFO']}",
        )
    )
    for f in findings:
        badge = _c(sev_color.get(f["severity"], "0"), f"[{f['severity']}]")
        out.append(f"  {badge} {f['rule_id']} {f['target']}: {f['title']}")

    receipt = stamped["merkle_receipt"]
    out.append(_c("90", f"\nSHA-384 Merkle Receipt: {receipt['merkle_root_sha384']}"))
    return "\n".join(out)
