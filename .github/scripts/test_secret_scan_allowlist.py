#!/usr/bin/env python3
"""Verify the generated gitleaks policy catches seeds and allows public keys."""

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import secret_scan_allowlist


GITLEAKS_VERSION = "8.30.1"
PUBLIC_STRKEY_RE = re.compile(rb"[GC][A-Z2-7]{55}")


def crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def base32_encode(data: bytes) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    output = []
    bits = 0
    value = 0
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            output.append(alphabet[(value >> bits) & 31])
    if bits:
        output.append(alphabet[(value << (5 - bits)) & 31])
    return "".join(output)


def fresh_secret_seed() -> str:
    seed = os.urandom(32)
    payload = bytes([0x90]) + seed
    return base32_encode(payload + crc16_xmodem(payload).to_bytes(2, "little"))


def gitleaks_report(source: Path, config: Path) -> list[dict]:
    report = source.parent / "gitleaks.json"
    proc = subprocess.run(
        [
            "gitleaks",
            "dir",
            str(source),
            "--config",
            str(config),
            "--no-banner",
            "--report-format",
            "json",
            "--report-path",
            str(report),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode not in (0, 1):
        raise AssertionError(
            f"gitleaks could not run (exit {proc.returncode}):\n{proc.stderr}"
        )
    if not report.exists():
        return []
    return json.loads(report.read_text(encoding="utf-8"))


class SecretScanAllowlistTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = Path(__file__).resolve().parents[2]
        cls.gitleaks_version = subprocess.run(
            ["gitleaks", "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, check=False
        )
        if cls.gitleaks_version.returncode != 0:
            raise unittest.SkipTest("gitleaks is not installed")
        if GITLEAKS_VERSION not in cls.gitleaks_version.stdout:
            raise AssertionError(
                f"gitleaks {GITLEAKS_VERSION} is required; got {cls.gitleaks_version.stdout.strip()}"
            )

    def test_generated_config_detects_fresh_seed_and_allows_public_addresses(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "gitleaks.toml"
            config.write_text(secret_scan_allowlist.CONFIG, encoding="utf-8")

            proc = subprocess.run(
                ["git", "-C", str(self.repo), "grep", "-I", "-h", "-o",
                 "-E", "[GC][A-Z2-7]{55}", "HEAD"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            public_addresses = sorted(set(
                token.decode("ascii")
                for token in re.findall(rb"[GC][A-Z2-7]{55}", proc.stdout)
            ))
            seed = fresh_secret_seed()
            source = tmp_path / "source"
            source.mkdir()
            (source / "sample.txt").write_text(
                "\n".join(public_addresses + [seed]),
                encoding="utf-8",
            )

            findings = gitleaks_report(source, config)
            secrets = [
                finding for finding in findings
                if seed in (finding.get("Match") or finding.get("Secret") or "")
            ]
            self.assertTrue(secrets, "fresh Stellar S... seed was not reported")
            for address in public_addresses:
                self.assertFalse(
                    any(address in json.dumps(finding) for finding in findings),
                    f"public address was reported: {address}",
                )

    def test_allowlist_must_exclude_s_prefix(self):
        self.assertIn("[GCMTXLB][A-Z2-7]{55}", secret_scan_allowlist.CONFIG)
        self.assertIn("S is deliberately absent", secret_scan_allowlist.CONFIG)

    def test_broken_allowlist_does_not_hide_seed(self):
        broken = secret_scan_allowlist.CONFIG.replace(
            "[GCMTXLB][A-Z2-7]{55}",
            "[SGCMTXLB][A-Z2-7]{55}",
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "gitleaks.toml"
            config.write_text(broken, encoding="utf-8")
            source = tmp_path / "source"
            source.mkdir()
            seed = fresh_secret_seed()
            (source / "seed.txt").write_text(seed, encoding="utf-8")
            findings = gitleaks_report(source, config)
            self.assertFalse(
                any(seed in json.dumps(finding) for finding in findings),
                "deliberately broken allowlist hid the seed",
            )


if __name__ == "__main__":
    unittest.main()
