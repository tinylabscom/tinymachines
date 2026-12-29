"""Keep the assumption gate fail-closed, even if a baseline is edited."""

from pathlib import Path
import subprocess
import tempfile
import unittest


class AssumptionTests(unittest.TestCase):
    def check_report(self, report, baseline, succeeds, message=""):
        script = Path(__file__).resolve().parent / "check-assumptions.sh"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "proof.log"
            expected = root / "expected.txt"
            actual = root / "actual.txt"
            log.write_text(report)
            expected.write_text(baseline)
            result = subprocess.run(
                ["bash", str(script), "claim", str(log), str(expected), str(actual)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)
            if message:
                self.assertIn(message, result.stderr)

    def test_accepts_only_the_reviewed_set(self):
        self.check_report("'claim' depends on axioms: [B, A]\n", "A\nB\n", True)
        self.check_report(
            "'claim' depends on axioms: [A, B, C]\n",
            "A\nB\n",
            False,
            "Assumptions changed",
        )

    def test_missing_or_wrong_report_cannot_pass(self):
        for report in [
            "",
            "warning only\n",
            "'another' depends on axioms: [A]\n",
            "'claim' depends on axioms: [A\n",
        ]:
            with self.subTest(report=report):
                self.check_report(report, "A\n", False, "No assumptions reported")

    def test_selects_one_complete_report_from_a_multi_theorem_log(self):
        for assumptions in ["B, A", "B,\n A"]:
            with self.subTest(assumptions=assumptions):
                self.check_report(
                    "'before' depends on axioms: [unexpected]\n"
                    f"'claim' depends on axioms: [{assumptions}]\n"
                    "'after' depends on axioms: [sorryAx]\n",
                    "A\nB\n",
                    True,
                )

    def test_sorry_cannot_be_enrolled_in_a_baseline(self):
        self.check_report(
            "'claim' depends on axioms: [A, sorryAx]\n",
            "A\nsorryAx\n",
            False,
            "Unproved Lean placeholder",
        )


if __name__ == "__main__":
    unittest.main()
