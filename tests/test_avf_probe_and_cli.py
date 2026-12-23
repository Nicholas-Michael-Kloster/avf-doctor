"""Unit & integration tests for avf_probe, report (SARIF 2.1.0 + SHA-384 Merkle), and CLI."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from avf_doctor.avf_probe import (
    audit_shadow,
    audit_sudoers,
    collect_adb_posture,
    decode_virtio_modalias,
    is_locked_shadow_hash,
    parse_cpuinfo,
    scan_avf_environment,
    scan_mountinfo_virtiofs,
    scan_process_hygiene,
    scan_systemd_autostart,
    scan_virtio_devices,
)
from avf_doctor.cli import main as cli_main
from avf_doctor.report import attach_merkle_receipt, compute_merkle_receipt, to_markdown, to_sarif
try:
    from tests.test_apk_audit import build_synthetic_apk
    from tests.test_elf_audit import build_synthetic_elf64
except ModuleNotFoundError:
    from test_apk_audit import build_synthetic_apk
    from test_elf_audit import build_synthetic_elf64


class TestAvfProbeAndReport(unittest.TestCase):
    def test_virtio_modalias_decoder(self) -> None:
        cases = [
            ("virtio:d00000001v00001AF4", "virtio-net", 0x01),
            ("virtio:d00000002v00001AF4", "virtio-blk", 0x02),
            ("virtio:d00000003v00001AF4", "virtio-console", 0x03),
            ("virtio:d00000004v00001AF4", "virtio-rng", 0x04),
            ("virtio:d00000005v00001AF4", "virtio-balloon", 0x05),
            ("virtio:d00000010v00001AF4", "virtio-gpu", 0x10),
            ("virtio:d00000012v00001AF4", "virtio-input", 0x12),
            ("virtio:d00000013v00001AF4", "virtio-vsock", 0x13),
            ("virtio:d00000019v00001AF4", "virtio-snd", 0x19),
            ("virtio:d0000001Av00001AF4", "virtiofs", 0x1A),
        ]
        for modalias, expected_slug, expected_id in cases:
            dec = decode_virtio_modalias(modalias)
            self.assertTrue(dec["valid"])
            self.assertEqual(dec["slug"], expected_slug)
            self.assertEqual(dec["device_id"], expected_id)
            self.assertEqual(dec["vendor_id"], 0x1AF4)

        bad = decode_virtio_modalias("pci:v00001AF4d00001000")
        self.assertFalse(bad["valid"])

    def test_debian13_locked_shadow_hashes_zero_false_positives(self) -> None:
        for locked in ("!", "*", "!*", "*!", "!!", "!$y$j9T$abc"):
            self.assertTrue(is_locked_shadow_hash(locked), f"Expected locked for {locked!r}")
        self.assertFalse(is_locked_shadow_hash(""))
        self.assertFalse(is_locked_shadow_hash("$y$j9T$realhash"))

        with tempfile.TemporaryDirectory() as td:
            etc = Path(td) / "etc"
            etc.mkdir()
            (etc / "shadow").write_text(
                "\n".join(
                    [
                        "root:*:20000:0:99999:7:::",
                        "systemd-network:!*:20000::::::",
                        "systemd-timesync:!*:20000::::::",
                        "messagebus:!*:20000::::::",
                        "polkitd:!*:20000::::::",
                        "devuser:$y$j9T$validhash:20000:0:99999:7:::",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            info, findings = audit_shadow(td)
            self.assertTrue(info["checked"])
            self.assertEqual(info["locked_accounts"], 5)
            self.assertEqual(info["active_accounts"], 1)
            self.assertEqual(findings, [])

            # Now test empty password & weak MD5 hash detection
            (etc / "shadow").write_text(
                "oops::20000:0:99999:7:::\nlegacy:$1$deadbeef$hash:20000:0:99999:7:::\n",
                encoding="utf-8",
            )
            info2, findings2 = audit_shadow(td)
            rule_ids = {f["rule_id"] for f in findings2}
            self.assertIn("AVF-VM-003", rule_ids)
            self.assertIn("AVF-VM-004", rule_ids)

    def test_merged_usr_systemd_deduplication(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            usr_sys = root / "usr" / "lib" / "systemd" / "system" / "multi-user.target.wants"
            usr_sys.mkdir(parents=True)
            (usr_sys / "demo.service").write_text("[Unit]\n", encoding="utf-8")
            # Symlink /lib -> usr/lib (merged-/usr layout)
            os.symlink(root / "usr" / "lib", root / "lib")

            res = scan_systemd_autostart(root)
            self.assertEqual(res["autostart_count"], 1)
            self.assertGreaterEqual(res["merged_usr_deduplicated"], 1)

    def test_synthetic_avf_tree_cpu_virtio_mountinfo_sudoers_proc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            sysfs = Path(td) / "sys"
            proc = Path(td) / "proc"

            # OS release & sudoers
            (root / "etc" / "sudoers.d").mkdir(parents=True)
            (root / "etc" / "os-release").write_text('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n', encoding="utf-8")
            (root / "etc" / "sudoers.d" / "90-cloud-init-users").write_text(
                "debian ALL=(ALL) NOPASSWD:ALL\n", encoding="utf-8"
            )

            # Synthetic non-PIE binary in /usr/local/bin + shell script
            bin_dir = root / "usr" / "local" / "bin"
            bin_dir.mkdir(parents=True)
            (bin_dir / "ttyd").write_bytes(build_synthetic_elf64(e_type=2, pt_load_align=0x4000, has_relro=True, bind_now=False))
            (bin_dir / "helper.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

            # Sysfs VirtIO devices
            for idx, mod in enumerate(["virtio:d00000013v00001AF4", "virtio:d0000001Av00001AF4", "virtio:d00000010v00001AF4"]):
                d = sysfs / "bus" / "virtio" / "devices" / f"virtio{idx}"
                d.mkdir(parents=True)
                (d / "modalias").write_text(mod + "\n", encoding="utf-8")

            # Procfs cpuinfo, mountinfo, zombie, and sleep 1d leak
            (proc / "self").mkdir(parents=True)
            (proc / "cpuinfo").write_text(
                "processor : 0\nCPU implementer : 0x41\nCPU part : 0xd05\nFeatures : fp asimd aes\n\n"
                "processor : 1\nCPU implementer : 0x41\nCPU part : 0xd44\nFeatures : fp asimd aes\n",
                encoding="utf-8",
            )
            (proc / "self" / "mountinfo").write_text(
                "51 91 0:47 / /mnt/shared rw,relatime shared:184 - virtiofs android rw\n",
                encoding="utf-8",
            )
            (proc / "101").mkdir()
            (proc / "101" / "stat").write_text("101 (defunct_proc) Z 1 1 1 0\n", encoding="utf-8")
            (proc / "202").mkdir()
            (proc / "202" / "stat").write_text("202 (sleep) S 1 1 1 0\n", encoding="utf-8")
            (proc / "202" / "cmdline").write_bytes(b"sleep\x001d\x00")

            report = scan_avf_environment(root_dir=root, sysfs_dir=sysfs, proc_dir=proc)
            self.assertEqual(report["cpu"]["core_count"], 2)
            self.assertEqual(report["virtio"]["device_count"], 3)
            self.assertTrue(report["virtio"]["likely_avf_guest"])
            self.assertEqual(len(report["virtiofs_mounts"]), 1)
            self.assertEqual(len(report["binaries_audited"]), 1)
            self.assertFalse(report["binaries_audited"][0]["hardening"]["pie"])

            rule_ids = {f["rule_id"] for f in report["findings"]}
            self.assertTrue({"AVF-VM-001", "AVF-VM-002", "AVF-VM-005", "AVF-VM-006", "AVF-ELF-001"}.issubset(rule_ids))

            # Verify deterministic SHA-384 Merkle receipt
            stamped1 = attach_merkle_receipt(report)
            stamped2 = attach_merkle_receipt(report)
            self.assertEqual(
                stamped1["merkle_receipt"]["merkle_root_sha384"],
                stamped2["merkle_receipt"]["merkle_root_sha384"],
            )
            self.assertEqual(len(stamped1["merkle_receipt"]["merkle_root_sha384"]), 96)
            self.assertEqual(stamped1["merkle_receipt"]["algorithm"], "SHA-384")

            # Verify SARIF 2.1.0 schema structure
            sarif = to_sarif(stamped1)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("$schema", sarif)
            self.assertEqual(len(sarif["runs"]), 1)
            driver = sarif["runs"][0]["tool"]["driver"]
            self.assertEqual(driver["name"], "avf-doctor")
            rule_ids_in_driver = {r["id"] for r in driver["rules"]}
            for result in sarif["runs"][0]["results"]:
                self.assertIn(result["ruleId"], rule_ids_in_driver)
                self.assertIn(result["level"], ("error", "warning", "note"))
                self.assertTrue(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])

    def test_cli_live_json_and_sarif_and_fail_on(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            non_pie_path = Path(td) / "sample_non_pie"
            non_pie_path.write_bytes(build_synthetic_elf64(e_type=2, pt_load_align=0x1000))
            sarif_out = Path(td) / "out.sarif"
            md_out = Path(td) / "out.md"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["elf", str(non_pie_path), "--json", "--sarif", str(sarif_out), "--md", str(md_out), "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["merkle_receipt"]["algorithm"], "SHA-384")
            self.assertTrue(sarif_out.is_file())
            self.assertTrue(md_out.is_file())
            sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")

        # Live CLI scan --json smoke test
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["scan", "--json"])
        self.assertEqual(rc2, 0)
        live = json.loads(buf2.getvalue())
        self.assertEqual(live["scan_type"], "avf-scan")
        self.assertEqual(len(live["merkle_receipt"]["merkle_root_sha384"]), 96)

    def test_cli_apk_virtio_markdown_and_adb_missing_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "demo.apk"
            apk_path.write_bytes(build_synthetic_apk(so_align=0x4000, compress_so=True, v1_sign=True))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["apk", str(apk_path), "--json"])
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            self.assertEqual(doc["scan_type"], "apk-audit")
            self.assertTrue(doc["apk_results"][0]["is_apk"])
            md = to_markdown(doc)
            self.assertIn("SHA-384 Merkle Root", md)

        adb_res = collect_adb_posture(adb_bin="definitely_nonexistent_adb_binary_xyz")
        self.assertFalse(adb_res["available"])
        self.assertIn("not found", adb_res["reason"])

        buf_v = io.StringIO()
        with redirect_stdout(buf_v):
            rc_v = cli_main(["virtio", "--json"])
        self.assertEqual(rc_v, 0)
        vdoc = json.loads(buf_v.getvalue())
        self.assertEqual(vdoc["scan_type"], "virtio")

    def test_no_personal_home_paths_in_repo(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        for path in repo_root.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.name == "test_avf_probe_and_cli.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn("/home/" + "droid", text, f"Personal path leaked in {path}")


if __name__ == "__main__":
    unittest.main()
