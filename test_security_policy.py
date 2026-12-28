import json
from pathlib import Path
import tempfile
import unittest

from security_policy.evaluator import (
    _classify,
    _parse_code,
    _parse_gitleaks,
    _parse_iac,
    _parse_sca,
    evaluate,
)


ROOT = Path(__file__).parent
POLICY_PATH = ROOT / "policy" / "security-policy-v1.json"
POLICY = json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def sarif(results, rules=()):
    return {
        "version": "2.1.0",
        "$schema": "https://example.invalid/sarif-schema.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": list(rules),
                    }
                },
                "results": results,
            }
        ],
    }


def create_scanner_artifacts(root, run_id="test-run"):
    code = root / f"snyk-code-reports-{run_id}"
    code_rule = {
        "id": "python/Example",
        "shortDescription": {"text": "Test issue"},
        "properties": {},
    }
    code_report = sarif(
        [
            {
                "ruleId": "python/Example",
                "level": "unmapped",
                "codeFlows": [
                    {"threadFlows": [{"locations": [{}, {}]}]}
                ],
            }
        ],
        [code_rule],
    )
    (code / "exit-status.txt").parent.mkdir(parents=True, exist_ok=True)
    (code / "exit-status.txt").write_text("1\n", encoding="utf-8")
    write_json(code / "results.json", code_report)
    write_json(code / "results.sarif", code_report)

    sca = root / f"snyk-open-source-reports-{run_id}"
    (sca / "exit-status.txt").parent.mkdir(parents=True, exist_ok=True)
    (sca / "exit-status.txt").write_text("0\n", encoding="utf-8")
    write_json(sca / "results.json", {"vulnerabilities": []})
    write_json(sca / "results.sarif", sarif([]))

    iac = root / f"snyk-iac-reports-{run_id}"
    (iac / "exit-status.txt").parent.mkdir(parents=True, exist_ok=True)
    (iac / "exit-status.txt").write_text("0\n", encoding="utf-8")
    write_json(iac / "results.json", {"infrastructureAsCodeIssues": []})
    write_json(iac / "results.sarif", sarif([]))

    gitleaks = root / f"gitleaks-reports-{run_id}"
    (gitleaks / "exit-status.txt").parent.mkdir(parents=True, exist_ok=True)
    (gitleaks / "exit-status.txt").write_text(
        "repository_json=0\nrepository_sarif=0\nfixture_json=1\nfixture_sarif=1\n",
        encoding="utf-8",
    )
    write_json(gitleaks / "repository.json", [])
    write_json(gitleaks / "repository.sarif", sarif([]))
    write_json(gitleaks / "fixture.json", [{"RuleID": "github-pat"}])
    write_json(gitleaks / "fixture.sarif", sarif([{"ruleId": "github-pat"}]))
    return code, sca, iac, gitleaks


class PolicyClassificationTest(unittest.TestCase):
    def classify(self, scanner, severity, evidence=None):
        return _classify(
            {
                "scanner": scanner,
                "severity": severity,
                "evidence": evidence or [],
            },
            POLICY,
        )

    def test_critical_and_high_fail(self):
        for severity in ("critical", "high"):
            with self.subTest(severity=severity):
                self.assertEqual(self.classify("snyk-open-source", severity)[0], "FAIL")
                self.assertEqual(self.classify("snyk-iac", severity)[0], "FAIL")

    def test_medium_requires_explicit_evidence(self):
        self.assertEqual(
            self.classify("snyk-open-source", "medium")[0],
            "NEEDS_REVIEW",
        )
        self.assertEqual(
            self.classify("snyk-open-source", "medium", ["known_exploitation"])[0],
            "FAIL",
        )
        self.assertEqual(
            self.classify("snyk-code", "medium", ["sarif_source_to_sink_code_flow"])[0],
            "FAIL",
        )
        self.assertEqual(
            self.classify("snyk-open-source", "medium", ["credible_reachability"])[0],
            "FAIL",
        )

    def test_unknown_and_low_are_explicit_nonblocking_decisions(self):
        self.assertEqual(self.classify("snyk-code", "unknown")[0], "NEEDS_REVIEW")
        self.assertEqual(self.classify("snyk-open-source", "low")[0], "PASS")

    def test_non_exempt_gitleaks_finding_fails(self):
        self.assertEqual(self.classify("gitleaks", "unknown")[0], "FAIL")


class ScannerParserTest(unittest.TestCase):
    def test_sca_parses_severity_and_only_credible_evidence(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifact = Path(temporary_directory)
            (artifact / "exit-status.txt").write_text("1\n", encoding="utf-8")
            write_json(
                artifact / "results.json",
                {
                    "vulnerabilities": [
                        {
                            "id": "SNYK-TEST-1",
                            "title": "Medium with no exploit evidence",
                            "severity": "medium",
                            "exploit": "Not Defined",
                            "reachability": None,
                            "from": ["fixture@0.0.0", "package@1.2.3"],
                        },
                        {
                            "id": "SNYK-TEST-2",
                            "title": "Known exploit maturity",
                            "severity": "medium",
                            "exploitMaturity": "Proof of Concept",
                        },
                        {
                            "id": "SNYK-TEST-3",
                            "title": "Explicit reachable evidence",
                            "severity": "medium",
                            "isReachable": True,
                        },
                    ]
                },
            )
            write_json(
                artifact / "results.sarif",
                sarif(
                    [
                        {"ruleId": "SNYK-TEST-1"},
                        {"ruleId": "SNYK-TEST-2"},
                        {"ruleId": "SNYK-TEST-3"},
                    ]
                ),
            )

            findings, status = _parse_sca(artifact, POLICY)

        self.assertEqual(status, 1)
        self.assertEqual(findings[0]["evidence"], [])
        self.assertEqual(findings[1]["evidence"], ["known_exploitation"])
        self.assertEqual(findings[2]["evidence"], ["credible_reachability"])
        self.assertEqual(_classify(findings[0], POLICY)[0], "NEEDS_REVIEW")
        self.assertEqual(_classify(findings[1], POLICY)[0], "FAIL")
        self.assertEqual(_classify(findings[2], POLICY)[0], "FAIL")

    def test_iac_public_exposure_rule_is_explicit_medium_evidence(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifact = Path(temporary_directory)
            (artifact / "exit-status.txt").write_text("1\n", encoding="utf-8")
            write_json(
                artifact / "results.json",
                {
                    "infrastructureAsCodeIssues": [
                        {
                            "publicId": "SNYK-CC-TF-18",
                            "title": "S3 Bucket is publicly readable",
                            "severity": "medium",
                        },
                        {
                            "publicId": "SNYK-CC-TF-45",
                            "title": "Logging is disabled",
                            "severity": "medium",
                        },
                    ]
                },
            )
            write_json(
                artifact / "results.sarif",
                sarif([{"ruleId": "SNYK-CC-TF-18"}, {"ruleId": "SNYK-CC-TF-45"}]),
            )

            findings, _ = _parse_iac(artifact, POLICY)

        self.assertEqual(
            findings[0]["evidence"],
            ["explicit_iac_public_exposure_rule"],
        )
        self.assertEqual(_classify(findings[0], POLICY)[0], "FAIL")
        self.assertEqual(findings[1]["evidence"], [])
        self.assertEqual(_classify(findings[1], POLICY)[0], "NEEDS_REVIEW")

    def test_code_sarif_maps_documented_levels_and_unknown(self):
        for sarif_level, expected_severity in (
            ("error", "high"),
            ("warning", "medium"),
            ("note", "low"),
            ("info", "low"),
            ("unexpected", "unknown"),
        ):
            with self.subTest(sarif_level=sarif_level):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    artifact = Path(temporary_directory)
                    (artifact / "exit-status.txt").write_text("1\n", encoding="utf-8")
                    report = sarif(
                        [{"ruleId": "python/Example", "level": sarif_level}],
                        [{"id": "python/Example", "properties": {}}],
                    )
                    write_json(artifact / "results.json", report)
                    write_json(artifact / "results.sarif", report)

                    findings, _ = _parse_code(artifact, POLICY)

                self.assertEqual(findings[0]["severity"], expected_severity)

    def test_explicit_sarif_severity_metadata_precedes_level(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifact = Path(temporary_directory)
            (artifact / "exit-status.txt").write_text("1\n", encoding="utf-8")
            report = sarif(
                [
                    {
                        "ruleId": "python/ExplicitSeverity",
                        "level": "error",
                        "properties": {"severity": "medium"},
                    },
                    {
                        "ruleId": "python/ExplicitScore",
                        "level": "error",
                        "properties": {"security-severity": "5.5"},
                    },
                    {"ruleId": "python/RuleSeverity", "level": "error"},
                ],
                [
                    {"id": "python/ExplicitSeverity", "properties": {}},
                    {"id": "python/ExplicitScore", "properties": {}},
                    {"id": "python/RuleSeverity", "properties": {"severity": "low"}},
                ],
            )
            write_json(artifact / "results.json", report)
            write_json(artifact / "results.sarif", report)

            findings, _ = _parse_code(artifact, POLICY)

        self.assertEqual(
            [finding["severity"] for finding in findings],
            ["medium", "medium", "low"],
        )

    def test_code_sarif_error_level_is_high_and_preserves_code_flow_evidence(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifact = Path(temporary_directory)
            (artifact / "exit-status.txt").write_text("1\n", encoding="utf-8")
            report = sarif(
                [
                    {
                        "ruleId": "python/Unknown",
                        "level": "error",
                        "codeFlows": [{"threadFlows": [{"locations": [{}, {}]}]}],
                    }
                ],
                [{"id": "python/Unknown", "properties": {}}],
            )
            write_json(artifact / "results.json", report)
            write_json(artifact / "results.sarif", report)

            findings, _ = _parse_code(artifact, POLICY)

        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["metadata"]["sarif_level"], "error")
        self.assertEqual(findings[0]["evidence"], ["sarif_source_to_sink_code_flow"])
        self.assertEqual(_classify(findings[0], POLICY)[0], "FAIL")

    def test_gitleaks_excludes_detector_fixture_and_withholds_secret_value(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifact = Path(temporary_directory)
            (artifact / "exit-status.txt").write_text(
                "repository_json=1\nrepository_sarif=1\nfixture_json=1\nfixture_sarif=1\n",
                encoding="utf-8",
            )
            finding = {
                "RuleID": "github-pat",
                "File": "a.py",
                "Fingerprint": "commit:a.py:rule:1",
                "Secret": "synthetic-token-never-copy",
                "Match": "synthetic-token-never-copy",
            }
            write_json(artifact / "repository.json", [finding])
            write_json(artifact / "repository.sarif", sarif([{"ruleId": "github-pat"}]))
            write_json(artifact / "fixture.json", [finding])
            write_json(artifact / "fixture.sarif", sarif([{"ruleId": "github-pat"}]))

            findings, _ = _parse_gitleaks(artifact, POLICY)

        self.assertEqual(len(findings), 1)
        self.assertEqual(_classify(findings[0], POLICY)[0], "FAIL")
        self.assertNotIn("Secret", findings[0])
        self.assertNotIn("Match", findings[0])

    def test_gitleaks_only_exact_configured_fingerprint_is_exempt(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifact = Path(temporary_directory)
            (artifact / "exit-status.txt").write_text(
                "repository_json=1\nrepository_sarif=1\nfixture_json=1\nfixture_sarif=1\n",
                encoding="utf-8",
            )
            finding = {"RuleID": "github-pat", "File": "a.py", "Fingerprint": "exact-fingerprint"}
            write_json(artifact / "repository.json", [finding])
            write_json(artifact / "repository.sarif", sarif([{"ruleId": "github-pat"}]))
            write_json(artifact / "fixture.json", [{"RuleID": "github-pat"}])
            write_json(artifact / "fixture.sarif", sarif([{"ruleId": "github-pat"}]))
            policy = {
                **POLICY,
                "gitleaks": {
                    **POLICY["gitleaks"],
                    "exempt_fingerprints": ["exact-fingerprint"],
                },
            }

            findings, _ = _parse_gitleaks(artifact, policy)

        self.assertEqual(findings, [])


class PolicyCompletenessTest(unittest.TestCase):
    def test_real_reports_and_run_identity_are_evaluated(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifacts_dir = Path(temporary_directory)
            code, sca, iac, _ = create_scanner_artifacts(artifacts_dir)
            write_json(
                sca / "results.json",
                {
                    "vulnerabilities": [
                        {"id": "HIGH", "title": "High", "severity": "high"},
                        {
                            "id": "MEDIUM",
                            "title": "Medium unknown reachability",
                            "severity": "medium",
                            "exploit": "Not Defined",
                            "reachability": None,
                        },
                    ]
                },
            )
            write_json(
                sca / "results.sarif",
                sarif([{"ruleId": "HIGH"}, {"ruleId": "MEDIUM"}]),
            )
            (sca / "exit-status.txt").write_text("1\n", encoding="utf-8")
            write_json(
                iac / "results.json",
                {
                    "infrastructureAsCodeIssues": [
                        {
                            "publicId": "SNYK-CC-TF-18",
                            "title": "Public exposure",
                            "severity": "medium",
                        }
                    ]
                },
            )
            write_json(
                iac / "results.sarif",
                sarif([{"ruleId": "SNYK-CC-TF-18"}]),
            )
            (iac / "exit-status.txt").write_text("1\n", encoding="utf-8")

            result = evaluate(artifacts_dir, POLICY_PATH, "test-run")

        self.assertEqual(result["scan_completeness"], "COMPLETE")
        self.assertEqual(result["finding_decision"], "FAIL")
        self.assertEqual(result["policy_status"], "FAIL")
        self.assertEqual(len(result["findings"]), 4)
        self.assertTrue(any(finding["severity"] == "unknown" for finding in result["findings"]))

    def test_missing_or_failed_report_is_incomplete_not_pass(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifacts_dir = Path(temporary_directory)
            create_scanner_artifacts(artifacts_dir)
            (artifacts_dir / "snyk-open-source-reports-test-run" / "exit-status.txt").write_text(
                "2\n", encoding="utf-8"
            )

            result = evaluate(artifacts_dir, POLICY_PATH, "test-run")

        self.assertEqual(result["scanners"]["snyk-open-source"]["status"], "INCOMPLETE")
        self.assertEqual(result["scan_completeness"], "INCOMPLETE")
        self.assertEqual(result["policy_status"], "INCOMPLETE")

    def test_scanner_status_and_report_disagreement_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifacts_dir = Path(temporary_directory)
            create_scanner_artifacts(artifacts_dir)
            (artifacts_dir / "snyk-open-source-reports-test-run" / "exit-status.txt").write_text(
                "1\n", encoding="utf-8"
            )

            result = evaluate(artifacts_dir, POLICY_PATH, "test-run")

        self.assertEqual(result["scanners"]["snyk-open-source"]["status"], "INCOMPLETE")
        self.assertEqual(result["policy_status"], "INCOMPLETE")

    def test_missing_artifact_is_incomplete_even_with_other_failures(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifacts_dir = Path(temporary_directory)
            create_scanner_artifacts(artifacts_dir)
            (artifacts_dir / "snyk-iac-reports-test-run").rename(
                artifacts_dir / "wrong-run-snyk-iac-reports"
            )

            result = evaluate(artifacts_dir, POLICY_PATH, "test-run")

        self.assertEqual(result["scan_completeness"], "INCOMPLETE")
        self.assertEqual(result["policy_status"], "INCOMPLETE")
        self.assertIn("snyk-iac", result["incomplete_reasons"][0])


if __name__ == "__main__":
    unittest.main()
