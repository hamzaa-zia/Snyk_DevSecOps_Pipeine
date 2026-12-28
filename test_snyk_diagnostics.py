import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).parent / "scripts" / "sanitize_snyk_diagnostics.py"


class SnykDiagnosticsTest(unittest.TestCase):
    def test_error_diagnostics_redact_secret_and_source(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            source_root = root / "fixtures"
            source_root.mkdir()
            source_line = "private_source_expression = user_input"
            (source_root / "app.py").write_text(source_line + "\n", encoding="utf-8")
            cli_output_path = root / "cli-output.txt"
            output_path = root / "diagnostics.txt"
            token = "test-token-placeholder"
            cli_output_path.write_text(
                f"ERROR Authentication failed for SNYK_TOKEN={token}\n{source_line}\n",
                encoding="utf-8",
            )

            environment = os.environ.copy()
            environment["SNYK_TOKEN"] = token
            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--exit-code",
                    "2",
                    "--cli-output-file",
                    str(cli_output_path),
                    "--output-file",
                    str(output_path),
                    "--source-root",
                    str(source_root),
                ],
                env=environment,
                check=True,
                capture_output=True,
                text=True,
            )

            diagnostics = output_path.read_text(encoding="utf-8")
            self.assertIn("Authentication failed", diagnostics)
            self.assertIn("[REDACTED]", diagnostics)
            self.assertNotIn(token, diagnostics)
            self.assertNotIn(source_line, diagnostics)

    def test_finding_exit_code_uses_report_reference_not_cli_output(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            cli_output_path = root / "cli-output.txt"
            output_path = root / "diagnostics.txt"
            cli_output_path.write_text("finding output that should not be copied", encoding="utf-8")

            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--exit-code",
                    "1",
                    "--cli-output-file",
                    str(cli_output_path),
                    "--output-file",
                    str(output_path),
                    "--source-root",
                    str(root),
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            diagnostics = output_path.read_text(encoding="utf-8")
            self.assertIn("findings (exit code 1)", diagnostics)
            self.assertNotIn("finding output", diagnostics)


if __name__ == "__main__":
    unittest.main()
