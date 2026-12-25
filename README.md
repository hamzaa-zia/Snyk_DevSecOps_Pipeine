# Snyk DevSecOps Pipeline

## Project status

This repository is in the **architecture and planning stage**. The design below records intended choices; it does not mean that a pipeline, application, integrations, or reports have been implemented, deployed, or validated.

## Purpose

Build a GitHub-based security pipeline that scans a deliberately vulnerable test application, applies a deterministic security policy, produces evidence-backed reports, and publishes both passing and failing assessments. The application framework and test cases have not yet been selected.

## Planned architecture

1. Keep the application and pipeline in one GitHub repository. Run GitHub Actions on GitHub-hosted runners for pushes, pull requests, and manual dispatches.
2. Run Gitleaks as a local pre-commit check and again in CI. In parallel, run Snyk Code (SAST), Snyk Open Source (SCA), Snyk IaC, and a secrets scan.
3. Save structured JSON and SARIF results. Use Python to normalize scanner output and a separate sanitization step to prepare findings for any AI use.
4. Apply the deterministic risk policy before optional Gemini analysis. The security gate—not AI—decides whether the run passes. Use Gemini only to explain sanitized findings and produce validated structured JSON; fall back gracefully if AI is unavailable.
5. Generate a PDF report with Python. Preserve reports and scan evidence as GitHub Actions artifacts, then publish both PASS and FAIL reports to Notion.
6. Before publication, calculate SHA-256 and verify the artifact's signature/attestation. GitHub artifact attestations are planned, subject to repository plan and visibility eligibility.

## Selected tools and rationale

| Tool | Planned role |
| --- | --- |
| GitHub repository and GitHub Actions | Single source of truth and CI orchestration, using GitHub-hosted runners rather than Jenkins. |
| Gitleaks | Detect secrets both before commit and in CI. |
| Snyk Code, Snyk Open Source, and Snyk IaC | Cover source-code, dependency, and infrastructure-as-code risks with parallel scans. |
| Python | Normalize scan data, validate structured report output, and generate the PDF; sanitization remains a separate step. |
| Gemini API | Optional explanatory analysis of sanitized findings. Free-tier use is provisional pending quota and data-use review; Gemini cannot override the security gate. |
| Notion | Publish the final PASS or FAIL report using an idempotent upsert. |
| GitHub Actions artifacts and artifact attestations | Retain run evidence and support integrity/signature verification before publication. |

## Policy and reporting principles

- Critical and High findings block; Medium findings are conditional; Low findings are non-blocking. Unknown severity requires review rather than an automatic pass. High and Critical IaC findings block.
- Secrets receive strict handling. Do not send raw secrets or unsanitized findings to Gemini.
- Report scan completeness, security-gate result, AI result, signature verification, and Notion delivery as **separate statuses**.
- A scanner failure means coverage is incomplete, not that no findings exist or that the run passed. Preserve evidence if reporting or publication fails.
- Keep a stable assessment ID, make Notion updates idempotent, and protect against concurrent updates. A native rerun should reassess the same commit rather than silently create a different assessment.

## Decisions still open

- Test application framework and test cases.
- Notion database/schema and access-control model.
- Eligibility and configuration requirements for GitHub artifact attestations in the target repository.

## References

- [GitHub Actions](https://docs.github.com/en/actions)
- [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Snyk Code](https://docs.snyk.io/scan-with-snyk/snyk-code)
- [Snyk Open Source](https://docs.snyk.io/scan-with-snyk/snyk-open-source)
- [Snyk IaC](https://docs.snyk.io/scan-with-snyk/snyk-iac)
- [Gemini API](https://ai.google.dev/gemini-api/docs)
- [Notion API](https://developers.notion.com/reference/intro)
