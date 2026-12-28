"""Evaluate scan outputs with the versioned deterministic security policy."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


SCANNERS = ("snyk-code", "snyk-open-source", "snyk-iac", "gitleaks")
SEVERITIES = {"critical", "high", "medium", "low"}
SARIF_LEVEL_SEVERITIES = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "info": "low",
}


class ReportError(ValueError):
    """A required report is missing, invalid, or has an unsupported shape."""


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ReportError(f"unreadable or invalid JSON: {path.name}") from error


def _validate_policy(policy: Any) -> dict[str, Any]:
    if not isinstance(policy, dict) or not isinstance(policy.get("policy_version"), str):
        raise ValueError("invalid policy configuration")
    if not isinstance(policy.get("baseline"), dict) or policy["baseline"].get("enabled") is not False:
        raise ValueError("policy baseline must remain disabled")
    severity = policy.get("severity")
    if not isinstance(severity, dict) or (
        severity.get("critical") != "FAIL"
        or severity.get("high") != "FAIL"
        or severity.get("low") != "PASS"
        or severity.get("unknown") != "NEEDS_REVIEW"
    ):
        raise ValueError("invalid severity policy")
    medium = severity.get("medium")
    if not isinstance(medium, dict) or (
        medium.get("credible_evidence_required") is not True
        or medium.get("with_evidence") != "FAIL"
        or medium.get("without_evidence") != "NEEDS_REVIEW"
    ):
        raise ValueError("invalid medium-severity policy")
    evidence = policy.get("medium_evidence")
    if not isinstance(evidence, dict) or not isinstance(
        evidence.get("minimum_code_flow_locations"), int
    ) or evidence["minimum_code_flow_locations"] < 2:
        raise ValueError("invalid medium evidence policy")
    for key in (
        "exploitation_values",
        "reachability_values",
        "public_exposure_iac_rule_ids",
    ):
        if not isinstance(evidence.get(key), list) or not all(
            isinstance(item, str) for item in evidence[key]
        ):
            raise ValueError("invalid medium evidence indicators")
    gitleaks = policy.get("gitleaks")
    if not isinstance(gitleaks, dict) or (
        gitleaks.get("non_exempt_finding") != "FAIL"
        or not isinstance(gitleaks.get("exempt_fingerprints"), list)
        or not all(isinstance(item, str) for item in gitleaks["exempt_fingerprints"])
    ):
        raise ValueError("invalid Gitleaks policy")
    scan_exit_codes = policy.get("scan_exit_codes")
    complete_statuses = (
        scan_exit_codes.get("complete") if isinstance(scan_exit_codes, dict) else None
    )
    if complete_statuses != [0, 1]:
        raise ValueError("invalid scanner exit-code policy")
    return policy


def _required_artifact(root: Path, name: str, run_id: str) -> Path:
    artifact = root / f"{name}-reports-{run_id}"
    if not artifact.is_dir():
        raise ReportError(f"missing artifact for {name} in run {run_id}")
    return artifact


def _read_status(path: Path) -> int:
    try:
        value = path.read_text(encoding="utf-8").strip()
        status = int(value)
    except (OSError, UnicodeError, ValueError) as error:
        raise ReportError(f"missing or invalid exit status: {path.name}") from error
    if status < 0:
        raise ReportError(f"invalid exit status: {path.name}")
    return status


def _validate_snyk_status(artifact: Path, policy: dict[str, Any]) -> int:
    status = _read_status(artifact / "exit-status.txt")
    if status not in policy["scan_exit_codes"]["complete"]:
        raise ReportError(f"Snyk scanner/tool failed with exit code {status}")
    return status


def _norm(value: Any) -> str:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(value))
    return value.strip().lower().replace("_", " ").replace("-", " ")


def _severity(value: Any) -> str:
    normalized = _norm(value)
    return normalized if normalized in SEVERITIES else "unknown"


def _sarif_document(path: Path) -> dict[str, Any]:
    document = _read_json(path)
    if not isinstance(document, dict) or document.get("version") != "2.1.0":
        raise ReportError(f"invalid SARIF document: {path.name}")
    runs = document.get("runs")
    if not isinstance(runs, list):
        raise ReportError(f"invalid SARIF runs: {path.name}")
    return document


def _sarif_result_count(document: dict[str, Any], label: str) -> int:
    count = 0
    for run in document["runs"]:
        if not isinstance(run, dict):
            raise ReportError(f"invalid SARIF run in {label}")
        results = run.get("results", [])
        if not isinstance(results, list):
            raise ReportError(f"invalid SARIF results in {label}")
        count += len(results)
    return count


def _sarif_security_severity(*values: Any, sarif_level: Any = None) -> str:
    for value in values:
        if not isinstance(value, dict):
            continue
        props = value.get("properties")
        if not isinstance(props, dict):
            continue
        explicit = _severity(props.get("severity"))
        if explicit != "unknown":
            return explicit
        score = props.get("security-severity")
        try:
            score = float(score)
        except (TypeError, ValueError):
            continue
        if 0 <= score <= 10:
            if score >= 9:
                return "critical"
            if score >= 7:
                return "high"
            if score >= 4:
                return "medium"
            return "low"
    return SARIF_LEVEL_SEVERITIES.get(_norm(sarif_level), "unknown")


def _sarif_rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tool = run.get("tool")
    driver = tool.get("driver", {}) if isinstance(tool, dict) else {}
    rules = driver.get("rules", []) if isinstance(driver, dict) else []
    if not isinstance(rules, list):
        return {}
    return {
        str(rule["id"]): rule
        for rule in rules
        if isinstance(rule, dict) and rule.get("id") is not None
    }


def _code_flow_evidence(result: dict[str, Any], policy: dict[str, Any]) -> list[str]:
    minimum = policy["medium_evidence"]["minimum_code_flow_locations"]
    flows = result.get("codeFlows", [])
    if not isinstance(flows, list):
        return []
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        threads = flow.get("threadFlows", [])
        if not isinstance(threads, list):
            continue
        if any(
            isinstance(thread, dict)
            and isinstance(thread.get("locations"), list)
            and len(thread["locations"]) >= minimum
            for thread in threads
        ):
            return ["sarif_source_to_sink_code_flow"]
    return []


def _walk_evidence(value: Any, policy: dict[str, Any]) -> list[str]:
    exploitation_values = {
        _norm(item) for item in policy["medium_evidence"]["exploitation_values"]
    }
    reachability_values = {
        _norm(item) for item in policy["medium_evidence"]["reachability_values"]
    }
    evidence: set[str] = set()

    def visit(node: Any, parent_key: str = "") -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                normalized_key = _norm(key)
                if normalized_key in {
                    "is exploit",
                    "known exploited",
                    "actively exploited",
                    "exploited",
                } and child is True:
                    evidence.add("known_exploitation")
                if normalized_key in {
                    "exploit",
                    "exploit maturity",
                    "known exploitation",
                    "known exploit",
                    "exploitation status",
                } and isinstance(child, str):
                    if _norm(child) in exploitation_values:
                        evidence.add("known_exploitation")
                if normalized_key in {
                    "reachable",
                    "is reachable",
                    "reachability",
                }:
                    if child is True or (
                        isinstance(child, str) and _norm(child) in reachability_values
                    ):
                        evidence.add("credible_reachability")
                visit(child, normalized_key)
        elif isinstance(node, list):
            for child in node:
                visit(child, parent_key)
        elif isinstance(node, str) and parent_key in {
            "exploit",
            "exploit maturity",
            "known exploitation",
            "known exploit",
            "exploitation status",
        }:
            if _norm(node) in exploitation_values:
                evidence.add("known_exploitation")

    visit(value)
    return sorted(evidence)


def _iac_evidence(item: dict[str, Any], policy: dict[str, Any]) -> list[str]:
    evidence = _walk_evidence(item, policy)
    rule_ids = {
        str(item).upper()
        for item in policy["medium_evidence"]["public_exposure_iac_rule_ids"]
    }
    if str(item.get("publicId", item.get("id", ""))).upper() in rule_ids:
        evidence.append("explicit_iac_public_exposure_rule")
    return sorted(set(evidence))


def _finding(
    scanner: str,
    identifier: str,
    title: str,
    severity: str,
    evidence: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "scanner": scanner,
        "finding_id": identifier,
        "title": title[:240],
        "severity": severity,
        "evidence": evidence or [],
        "metadata": metadata or {},
    }


def _parse_code(artifact: Path, policy: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    status = _validate_snyk_status(artifact, policy)
    # Snyk Code writes SARIF content to both results.sarif and results.json.
    json_report = _sarif_document(artifact / "results.json")
    document = _sarif_document(artifact / "results.sarif")
    if _sarif_result_count(json_report, "Snyk Code JSON") != _sarif_result_count(
        document, "Snyk Code SARIF"
    ):
        raise ReportError("Snyk Code JSON and SARIF finding counts disagree")
    findings: list[dict[str, Any]] = []
    for run in document["runs"]:
        if not isinstance(run, dict):
            raise ReportError("invalid Snyk Code SARIF run")
        rules = _sarif_rules(run)
        results = run.get("results", [])
        if not isinstance(results, list):
            raise ReportError("invalid Snyk Code SARIF results")
        for result in results:
            if not isinstance(result, dict):
                raise ReportError("invalid Snyk Code SARIF result")
            rule_id = str(result.get("ruleId", "unknown"))
            rule = rules.get(rule_id, {})
            short_description = rule.get("shortDescription", {})
            title = (
                short_description.get("text", rule_id)
                if isinstance(short_description, dict)
                else rule_id
            )
            severity = _sarif_security_severity(
                result, rule, sarif_level=result.get("level")
            )
            findings.append(
                _finding(
                    "snyk-code",
                    rule_id,
                    str(title),
                    severity,
                    _code_flow_evidence(result, policy),
                    {"sarif_level": result.get("level", "unknown")},
                )
            )
    if (status == 1) != bool(findings):
        raise ReportError("Snyk Code findings disagree with scanner exit status")
    return findings, status


def _parse_sca(artifact: Path, policy: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    status = _validate_snyk_status(artifact, policy)
    report = _read_json(artifact / "results.json")
    sarif_report = _sarif_document(artifact / "results.sarif")
    vulnerabilities = report.get("vulnerabilities") if isinstance(report, dict) else None
    if not isinstance(vulnerabilities, list):
        raise ReportError("Snyk Open Source report has no vulnerabilities list")
    findings = []
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            raise ReportError("invalid Snyk Open Source finding")
        identifier = str(vulnerability.get("id", vulnerability.get("name", "unknown")))
        findings.append(
            _finding(
                "snyk-open-source",
                identifier,
                str(vulnerability.get("title", identifier)),
                _severity(vulnerability.get("severity")),
                _walk_evidence(vulnerability, policy),
                {
                    "package": vulnerability.get("name", "unknown"),
                    "version": vulnerability.get("version", "unknown"),
                },
            )
        )
    sarif_count = _sarif_result_count(
        sarif_report, "Snyk Open Source SARIF"
    )
    if sarif_count != len(vulnerabilities):
        raise ReportError("Snyk Open Source JSON and SARIF finding counts disagree")
    if (status == 1) != bool(findings):
        raise ReportError("Snyk Open Source findings disagree with scanner exit status")
    return findings, status


def _parse_iac(artifact: Path, policy: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    status = _validate_snyk_status(artifact, policy)
    report = _read_json(artifact / "results.json")
    sarif_report = _sarif_document(artifact / "results.sarif")
    issues = report.get("infrastructureAsCodeIssues") if isinstance(report, dict) else None
    if not isinstance(issues, list):
        raise ReportError("Snyk IaC report has no infrastructureAsCodeIssues list")
    findings = []
    for issue in issues:
        if not isinstance(issue, dict):
            raise ReportError("invalid Snyk IaC finding")
        identifier = str(issue.get("publicId", issue.get("id", "unknown")))
        findings.append(
            _finding(
                "snyk-iac",
                identifier,
                str(issue.get("title", identifier)),
                _severity(issue.get("severity")),
                _iac_evidence(issue, policy),
                {"file": issue.get("path", "unknown")},
            )
        )
    if _sarif_result_count(sarif_report, "Snyk IaC SARIF") != len(issues):
        raise ReportError("Snyk IaC JSON and SARIF finding counts disagree")
    if (status == 1) != bool(findings):
        raise ReportError("Snyk IaC findings disagree with scanner exit status")
    return findings, status


def _gitleaks_status(path: Path, policy: dict[str, Any]) -> dict[str, int]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise ReportError("missing or unreadable Gitleaks exit-status.txt") from error
    statuses: dict[str, int] = {}
    for line in lines:
        if "=" not in line:
            raise ReportError("invalid Gitleaks exit-status.txt")
        key, value = line.split("=", 1)
        try:
            statuses[key] = int(value)
        except ValueError as error:
            raise ReportError("invalid Gitleaks exit-status.txt") from error
    required = {
        "repository_json",
        "repository_sarif",
        "fixture_json",
        "fixture_sarif",
    }
    complete_statuses = policy["scan_exit_codes"]["complete"]
    if set(statuses) != required or any(
        value not in complete_statuses for value in statuses.values()
    ):
        raise ReportError("incomplete or failed Gitleaks scan statuses")
    if statuses["repository_json"] != statuses["repository_sarif"]:
        raise ReportError("Gitleaks repository JSON and SARIF statuses disagree")
    if statuses["fixture_json"] != 1 or statuses["fixture_sarif"] != 1:
        raise ReportError("Gitleaks did not confirm the expected synthetic fixture")
    return statuses


def _parse_gitleaks(
    artifact: Path, policy: dict[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    statuses = _gitleaks_status(artifact / "exit-status.txt", policy)
    repository_findings = _read_json(artifact / "repository.json")
    repository_sarif = _sarif_document(artifact / "repository.sarif")
    fixture_findings = _read_json(artifact / "fixture.json")
    fixture_sarif = _sarif_document(artifact / "fixture.sarif")
    if not isinstance(repository_findings, list) or not isinstance(fixture_findings, list):
        raise ReportError("Gitleaks JSON reports must be arrays")
    if not fixture_findings:
        raise ReportError("Gitleaks synthetic fixture report is empty")
    if _sarif_result_count(repository_sarif, "Gitleaks repository SARIF") != len(
        repository_findings
    ):
        raise ReportError("Gitleaks repository JSON and SARIF finding counts disagree")
    if _sarif_result_count(fixture_sarif, "Gitleaks fixture SARIF") != len(
        fixture_findings
    ):
        raise ReportError("Gitleaks fixture JSON and SARIF finding counts disagree")
    if (statuses["repository_json"] == 0) != (not repository_findings):
        raise ReportError("Gitleaks repository finding list disagrees with exit status")
    if (statuses["repository_json"] == 1) != bool(repository_findings):
        raise ReportError("Gitleaks repository finding list disagrees with exit status")

    exemptions = set(policy["gitleaks"]["exempt_fingerprints"])
    findings = []
    for index, item in enumerate(repository_findings, start=1):
        if not isinstance(item, dict):
            raise ReportError("invalid Gitleaks repository finding")
        fingerprint = str(item.get("Fingerprint", ""))
        if fingerprint and fingerprint in exemptions:
            continue
        file_name = str(item.get("File", "unknown"))
        rule_id = str(item.get("RuleID", "unknown"))
        findings.append(
            _finding(
                "gitleaks",
                f"gitleaks-{index}",
                "Detected a secret; value withheld",
                "unknown",
                [],
                {"rule_id": rule_id, "file": file_name},
            )
        )
    return findings, statuses


def _classify(finding: dict[str, Any], policy: dict[str, Any]) -> tuple[str, str]:
    scanner = finding["scanner"]
    if scanner == "gitleaks":
        return (
            policy["gitleaks"]["non_exempt_finding"],
            "non-exempt secret finding",
        )
    severity = finding["severity"]
    severity_policy = policy["severity"]
    if severity in ("critical", "high"):
        return severity_policy[severity], f"{severity} severity"
    if severity == "medium":
        if finding["evidence"]:
            return (
                severity_policy["medium"]["with_evidence"],
                "medium severity with credible evidence: "
                + ", ".join(finding["evidence"]),
            )
        return (
            severity_policy["medium"]["without_evidence"],
            "medium severity without confirmed exploitation or reachability evidence",
        )
    if severity == "low":
        return severity_policy["low"], "low severity is non-blocking"
    return severity_policy["unknown"], "severity is unknown or not supplied by the scanner"


def _summary(result: dict[str, Any]) -> str:
    lines = [
        "# Deterministic security policy result",
        "",
        f"- **Policy:** `{result['policy_version']}`",
        f"- **Run:** `{result['run_id']}`",
        f"- **Scan completeness:** **{result['scan_completeness']}**",
        f"- **Finding decision:** **{result['finding_decision']}**",
        f"- **Policy status:** **{result['policy_status']}**",
        "",
        "This is a deterministic policy result; AI does not decide or override it. The scan workflow and this gate do not yet define the final reporting conclusion. A successful workflow run is not, by itself, a security PASS.",
        "",
        "## Scanner inputs",
        "",
    ]
    for scanner in SCANNERS:
        status = result["scanners"].get(scanner, {})
        lines.append(
            f"- **{scanner}:** {status.get('status', 'INCOMPLETE')} "
            f"(exit status {status.get('exit_status', 'unavailable')})"
        )
        for reason in status.get("reasons", []):
            lines.append(f"  - {reason}")
    lines.extend(["", "## Findings", ""])
    if not result["findings"]:
        lines.append("No findings were evaluated.")
    else:
        for finding in result["findings"]:
            lines.append(
                f"- **{finding['decision']} — {finding['scanner']} / "
                f"{finding['finding_id']} ({finding['severity']})**: "
                f"{finding['reason']}"
            )
    if result["incomplete_reasons"]:
        lines.extend(["", "## Incomplete inputs", ""])
        lines.extend(f"- {reason}" for reason in result["incomplete_reasons"])
    lines.append("")
    return "\n".join(lines)


def evaluate(
    artifacts_dir: Path, policy_path: Path, run_id: str
) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", run_id):
        raise ValueError("invalid workflow run identifier")
    policy = _validate_policy(_read_json(policy_path))

    result: dict[str, Any] = {
        "schema_version": 1,
        "policy_version": policy["policy_version"],
        "run_id": run_id,
        "scan_completeness": "COMPLETE",
        "finding_decision": "PASS",
        "policy_status": "PASS",
        "scanners": {},
        "findings": [],
        "incomplete_reasons": [],
    }
    parsed: dict[str, tuple[list[dict[str, Any]], Any]] = {}
    parsers = {
        "snyk-code": _parse_code,
        "snyk-open-source": _parse_sca,
        "snyk-iac": _parse_iac,
        "gitleaks": _parse_gitleaks,
    }
    for scanner, parser in parsers.items():
        try:
            artifact = _required_artifact(artifacts_dir, scanner, run_id)
            findings, status = parser(artifact, policy)
            parsed[scanner] = (findings, status)
            result["scanners"][scanner] = {
                "status": "COMPLETE",
                "exit_status": (
                    status if isinstance(status, int) else status["repository_json"]
                ),
                "findings": len(findings),
                "reasons": [],
            }
        except (ReportError, KeyError, TypeError, ValueError) as error:
            message = str(error)
            result["scanners"][scanner] = {
                "status": "INCOMPLETE",
                "exit_status": None,
                "findings": 0,
                "reasons": [message],
            }
            result["incomplete_reasons"].append(f"{scanner}: {message}")

    for scanner in SCANNERS:
        for finding in parsed.get(scanner, ([], None))[0]:
            decision, reason = _classify(finding, policy)
            result["findings"].append(
                {
                    **finding,
                    "decision": decision,
                    "reason": reason,
                }
            )

    decisions = {finding["decision"] for finding in result["findings"]}
    if "FAIL" in decisions:
        result["finding_decision"] = "FAIL"
    elif "NEEDS_REVIEW" in decisions:
        result["finding_decision"] = "NEEDS_REVIEW"

    if result["incomplete_reasons"]:
        result["scan_completeness"] = "INCOMPLETE"
        result["policy_status"] = "INCOMPLETE"
    else:
        result["policy_status"] = result["finding_decision"]
    result["summary"] = _summary(result)
    return result


def _incomplete_result(run_id: str, error: Exception) -> dict[str, Any]:
    reason = f"policy evaluator operational error: {type(error).__name__}"
    result = {
        "schema_version": 1,
        "policy_version": "unknown",
        "run_id": run_id,
        "scan_completeness": "INCOMPLETE",
        "finding_decision": "NEEDS_REVIEW",
        "policy_status": "INCOMPLETE",
        "scanners": {
            scanner: {
                "status": "INCOMPLETE",
                "exit_status": None,
                "findings": 0,
                "reasons": [reason],
            }
            for scanner in SCANNERS
        },
        "findings": [],
        "incomplete_reasons": [reason],
    }
    result["summary"] = _summary(result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = evaluate(args.artifacts_dir, args.policy, args.run_id)
    except Exception as error:  # Fail closed to INCOMPLETE for operational errors.
        result = _incomplete_result(args.run_id, error)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    args.summary.write_text(result["summary"], encoding="utf-8")
    print(f"Policy status: {result['policy_status']}")
    print(f"Scan completeness: {result['scan_completeness']}")


if __name__ == "__main__":
    main()
