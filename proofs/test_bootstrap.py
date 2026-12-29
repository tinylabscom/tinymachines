"""Exercise proof tooling with local fixtures instead of downloads or compilers."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        source = Path(__file__).resolve().parent
        (self.root / "proofs").mkdir()
        (self.root / "tools").mkdir()
        shutil.copyfile(source / "check.sh", self.root / "proofs/check.sh")
        shutil.copyfile(source.parent / "tools/pins.txt", self.root / "tools/pins.txt")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "RUSTUP_HOME": str(self.root / "rustup"),
            "ELAN_HOME": str(self.root / "elan"),
            "TM_PROOF_TOOLS": str(self.root / "aeneas"),
        }
        self.stub("uname", "printf 'Darwin arm64\\n'")
        self.stub("rustup", "exit 0")
        self.stub("curl", 'echo "Unexpected download" >&2; exit 99')

    def stub(self, name, body):
        path = self.bin / name
        path.write_text(f"#!/bin/sh\nset -eu\n{body}\n")
        path.chmod(0o755)

    def run_script(self, *args):
        return subprocess.run(
            ["bash", str(self.root / "proofs/check.sh"), *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def prepare_elan(self):
        self.stub("elan", "exit 0")
        home = Path(self.env["ELAN_HOME"]) / "bin"
        home.mkdir(parents=True)
        shutil.copy(self.bin / "elan", home / "elan")

    def test_check_requires_explicit_bootstrap(self):
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Run just bootstrap", result.stderr)
        self.assertFalse((self.root / "target").exists())

    def test_unknown_arguments_and_platform_refuse_before_download(self):
        for args in [("--unknown",), ("--bootstrap", "extra")]:
            with self.subTest(args=args):
                result = self.run_script(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Usage:", result.stderr)
        self.stub("uname", "printf 'Darwin x86_64\\n'")
        result = self.run_script("--bootstrap")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No pinned Aeneas release", result.stderr)
        self.assertFalse((self.root / "target").exists())

    def test_bad_installer_digest_refuses_before_extraction(self):
        self.stub(
            "curl",
            'test "$1" = -fsSL; test "$2" = -o\n'
            'printf "not the pinned installer" > "$3"',
        )
        marker = self.root / "extracted"
        self.stub("tar", f'touch "{marker}"; exit 99')
        result = self.run_script("--bootstrap")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Archive digest mismatch:", result.stderr)
        self.assertFalse(marker.exists())
        self.assertFalse((self.root / "elan").exists())

    def test_bad_aeneas_digest_refuses_before_extraction(self):
        self.prepare_elan()
        self.stub(
            "curl",
            'test "$1" = -fsSL; test "$2" = -o\n'
            'printf "not the pinned translator" > "$3"',
        )
        marker = self.root / "extracted"
        self.stub("tar", f'touch "{marker}"; exit 99')
        result = self.run_script("--bootstrap")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Archive digest mismatch:", result.stderr)
        self.assertFalse(marker.exists())

    def prepare_tools(self):
        self.prepare_elan()
        pins = (self.root / "tools/pins.txt").read_text().splitlines()
        release = next(
            line.split()[1]
            for line in pins
            if line.startswith("aeneas/macos-aarch64 ")
        )
        tool = Path(self.env["TM_PROOF_TOOLS"]) / "macos-aarch64" / release
        tool.mkdir(parents=True)
        for name in ["aeneas", "charon"]:
            (tool / name).touch(mode=0o755)
        backend = tool / "backends/lean"
        backend.mkdir(parents=True)
        (backend / "lean-toolchain").write_text("fixture-lean\n")
        (backend / ".tm-ready").touch()
        return tool

    def test_shared_translator_cache_is_platform_specific(self):
        self.prepare_tools()
        result = self.run_script("--bootstrap")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.stub("uname", "printf 'Linux x86_64\\n'")
        result = self.run_script("--bootstrap")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unexpected download", result.stderr)

    def test_missing_charon_cannot_report_ready(self):
        tool = self.prepare_tools()
        (tool / "charon").unlink()
        result = self.run_script("--bootstrap")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing charon", result.stderr)

    def test_check_rejects_missing_or_opaque_production_bodies(self):
        tool = self.prepare_tools()
        (self.root / "crates/tm-runtime").mkdir(parents=True)
        self.stub("cargo", "exit 0")
        self.stub("charon", "exit 0")
        shutil.copy(self.bin / "charon", tool / "charon")
        bodies = [
            "launch.verify_inputs",
            "launch.verify_for_fixture",
            "launch.verify_for_launch",
            "launch.evidence.Attempt.create",
            "launch.evidence.Attempt.open",
            "launch.evidence.Attempt.signer",
            "launch.evidence.Attempt.observe",
            "tm_audit.journal.AuditJournal.create_certified",
            "tm_audit.journal.AuditJournal.signer_fingerprint",
            "tm_audit.journal.AuditJournal.observe",
            "tm_audit.journal.AuditJournal.stage",
            "tm_audit.journal.AuditJournal.commit",
            "tm_audit.journal.AuditJournal.write_frame",
            "tm_audit.wire.Signer.load",
            "launch.evidence.Attempt.Insts.Tm_runtimeLaunchInputObserver.observe",
            "launch.cold.local.assemble_boot_inputs",
            "boot.VerifiedBootBundle.impl.kernel",
            "boot.VerifiedBootBundle.impl.initramfs",
            "disk.Tree.impl.leaves",
            "tm_package.PackageDigest.as_bytes",
            "disk.VerifiedDisk.vmm",
        ]
        for body in bodies:
            for replacement in ["-- absent", f"def {body}.closure := Unit", f"axiom {body} : Unit"]:
                declarations = "\n".join(
                    replacement if name == body else f"def {name} := Unit" for name in bodies
                )
                with self.subTest(body=body, replacement=replacement):
                    self.stub(
                        "aeneas",
                        'while [ "$1" != -dest ]; do shift; done; shift\n'
                        'mkdir -p "$1"\n'
                        f'printf "%s\\n" "{declarations}" > "$1/Funs.lean"\n'
                        'touch "$1/Types.lean"',
                    )
                    shutil.copy(self.bin / "aeneas", tool / "aeneas")
                    result = self.run_script()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"{body} was not translated to a function body", result.stderr)

    def test_relative_overrides_refuse_before_installation(self):
        for name in ["RUSTUP_HOME", "ELAN_HOME", "TM_PROOF_TOOLS"]:
            with self.subTest(name=name):
                saved = self.env[name]
                self.env[name] = "relative-tools"
                result = self.run_script("--bootstrap")
                self.env[name] = saved
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("must be absolute", result.stderr)
        self.assertFalse((self.root / "target").exists())

    def test_failed_preparation_retries_and_then_reuses_downloads(self):
        tool = self.prepare_tools()
        backend = tool / "backends/lean"
        (backend / ".tm-ready").unlink()
        (backend / ".lake/packages/mathlib").mkdir(parents=True)
        for name in ["Aeneas", "AeneasMeta"]:
            (backend / name).mkdir()
            (backend / f"{name}.lean").write_text("import Mathlib.Fixture\n")
        archive = self.root / "fixture.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for path in tool.iterdir():
                tar.add(path, arcname=path.name)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.root / "tools/pins.txt").write_text(
            f"aeneas/macos-aarch64 fixture sha256:{digest}\n"
        )
        shutil.rmtree(tool)
        self.stub("curl", f'test "$2" = -o; cp "{archive}" "$3"')
        marker = self.root / "lake-failed"
        self.stub(
            "lake",
            f'if [ ! -f "{marker}" ]; then touch "{marker}"; exit 1; fi',
        )
        shutil.copy(self.bin / "lake", Path(self.env["ELAN_HOME"]) / "bin/lake")
        prepared = tool.parent / "fixture" / "backends/lean/.tm-ready"
        result = self.run_script("--bootstrap")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(marker.exists())
        self.assertFalse(prepared.exists())

        self.stub("curl", 'echo "Unexpected download" >&2; exit 99')
        result = self.run_script("--bootstrap")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(prepared.exists())
        self.stub("lake", 'echo "Unexpected preparation" >&2; exit 99')
        shutil.copy(self.bin / "lake", Path(self.env["ELAN_HOME"]) / "bin/lake")
        result = self.run_script("--bootstrap")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "target/proofs/elan.tar.gz").exists())
        self.assertFalse((self.root / "target/proofs/aeneas.tar.gz").exists())


if __name__ == "__main__":
    unittest.main()
