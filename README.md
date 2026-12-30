# Snyk DevSecOps Pipeline

## Project status

This repository contains a local Flask commerce API, isolated intentionally vulnerable scanner fixtures, and a GitHub Actions scan workflow with a deterministic policy evaluation job. AI analysis, final reporting, and integrations have not been implemented.

## Purpose

Build a GitHub-based security pipeline that scans a deliberately vulnerable test application, applies a deterministic security policy, produces evidence-backed reports, and publishes both passing and failing assessments. The local app, isolated fixtures, scan workflow, and non-blocking deterministic policy job are implemented; AI analysis, final reporting, and publication remain future work.

## Planned architecture

1. Keep the application and pipeline in one GitHub repository. Run GitHub Actions on GitHub-hosted runners for pushes, pull requests, and manual dispatches.
2. Run Gitleaks as a local pre-commit check and again in CI. In parallel, run Snyk Code (SAST), Snyk Open Source (SCA), and Snyk IaC, then evaluate their reports and Gitleaks results with the deterministic hybrid severity/exploitability policy.
3. Save structured JSON and SARIF results. Python normalizes scanner output for policy evaluation; a separate sanitization step is still required before any AI use.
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

## Local Flask app and scanner fixtures

The app in `app.py` binds to `127.0.0.1:5000` and provides health, product catalog, registration/login, per-user cart, simulated checkout, and order history endpoints. SQLite data is stored locally in `instance/commerce.sqlite3`; the file is ignored by Git. Passwords are hashed, and expiring bearer tokens are stored as hashes. The payment simulator creates a local confirmation only; it does not accept card details or contact a payment provider. This is a learning app, not a production service: it has no deployment configuration, real payment processing, or production identity controls.

Scanner fixtures live under `fixtures/`, are deliberately vulnerable test data, and are not imported or mounted by the commerce app. **Never deploy, expose, or use these fixtures with real data or credentials.** The isolated fixture requirements are scanned by Snyk Open Source; do not install the vulnerable Flask pin in the app's virtual environment.

Set up, test, and run the local app from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v
python app.py
```

The API is available only on localhost. `GET /health` returns `{"status":"ok"}` and `GET /api/products` returns the seeded catalog with prices in USD cents. The main API routes are:

| Method and path | Authentication | Purpose |
| --- | --- | --- |
| `POST /api/auth/register` | Public | Create an account with `name`, `email`, and a 12–128 character `password`. |
| `POST /api/auth/login` | Public | Verify credentials and return an expiring bearer token. |
| `POST /api/auth/logout` | Bearer token | Revoke the current token. |
| `GET /api/products` | Public | List the seeded product catalog and stock. |
| `GET /api/cart` | Bearer token | Read the signed-in user's cart and total. |
| `PUT /api/cart/items/<product_id>` | Bearer token | Set a positive integer `quantity`, subject to available stock. |
| `DELETE /api/cart/items/<product_id>` | Bearer token | Remove an item from the cart. |
| `POST /api/checkout` | Bearer token | Run simulated payment, decrement stock, and create a confirmed order. |
| `GET /api/orders` | Bearer token | List the signed-in user's orders. |
| `GET /api/orders/<order_id>` | Bearer token | Read one of the signed-in user's orders. |

JSON errors use an `error` object with a stable `code` and readable `message`. Tests use temporary SQLite databases, so they do not modify the local app database. Stop the app with Ctrl+C.

Run individual scans from the repository root when the corresponding CLI is installed (Snyk also requires valid authentication):

```bash
gitleaks dir --redact=100 --ignore-gitleaks-allow fixtures/gitleaks
snyk code test fixtures/snyk-code
snyk test --file=fixtures/snyk-code/requirements.txt
snyk iac test fixtures/snyk-iac
```

The Gitleaks fixture contains a synthetic, nonfunctional token pattern and an allow comment so ordinary repository scans do not fail on intentional test data; the command above explicitly ignores that comment and redacts the detected value. The Snyk Open Source fixture pins Flask 2.2.4, which Snyk lists as affected by [SNYK-PYTHON-FLASK-5490129](https://security.snyk.io/vuln/SNYK-PYTHON-FLASK-5490129); this is test metadata only and must not be added to the baseline requirements. The Terraform fixture describes a public-read S3 bucket policy as static input; do not run `terraform apply`.

## GitHub Actions scan workflow

`.github/workflows/security-scans.yml` runs four independent jobs on pushes, pull requests, and manual dispatches. Snyk is asked for separate JSON and SARIF reports, and each Snyk job records its CLI exit status; a 14-day artifact uploads the files produced even when a scan reports findings or a CLI error. The Open Source job installs only the fixture requirements into a temporary Python virtual environment before scanning; it does not install the vulnerable dependency into the baseline app environment. (Snyk Code may not create a JSON report when it finds no issues.) Snyk's documented exit status `1` means the scan completed with findings; status `0` means no findings; other statuses are treated as scanner/tool errors. Each Snyk artifact includes a diagnostic text file: if `SNYK_TOKEN` is unavailable the CLI is not run and status `2` clearly marks that as an authentication/configuration failure, not a finding. For other CLI errors, stdout and stderr are kept out of the job log; a bounded diagnostic artifact redacts the token and fixture source excerpts. Gitleaks checks the repository and separately confirms that the synthetic fixture is detected, with reports redacted. Actions are pinned to full commit SHAs; the Gitleaks release archive is pinned by version and SHA-256.

Before a Snyk job can authenticate, add a repository Actions secret named `SNYK_TOKEN` in **Settings → Secrets and variables → Actions**. Use the GitHub UI's secret input; never put the token in source, a command, or chat. GitHub does not provide repository secrets to workflows triggered by pull requests from forks, so Snyk jobs for those runs will report an authentication/tool error while still attempting to retain status and reports.

To review a run, open the repository's **Actions** tab, select **Security scans**, and open the run. Scanner outputs and the deterministic policy result are separate downloadable artifacts; the policy result is also summarized in the run page. Finding exit statuses are reported as findings rather than tool failures, then evaluated by the policy job. The policy is a gate result for findings and completeness, not a final workflow conclusion or reporting artifact.

## Deterministic policy evaluation

`policy/security-policy-v1.json` is the versioned source of policy rules; `security_policy/evaluator.py` consumes the scanner outputs and emits a machine-readable result plus Markdown summary. It evaluates every finding in the current run without a baseline. Critical and High findings fail. Low findings pass. Medium findings fail only when the parsed report supplies configured credible evidence (known exploitation, explicit reachability, a SARIF source-to-sink code flow, or the specifically configured IaC public-exposure rule); otherwise they are `NEEDS_REVIEW`. For Snyk Code SARIF, explicit `properties.severity` or `security-severity` takes precedence; when absent, documented SARIF levels map `error` to High, `warning` to Medium, and `note`/`info` to Low. Unrecognized or missing levels remain unknown and require review. The Medium IaC finding `SNYK-CC-TF-18` fails because the policy explicitly configures that public-exposure rule as credible evidence; the IaC severity itself remains Medium. Non-exempt Gitleaks findings fail; the exemption list is currently empty. The intentional fixture-detection report is required for scanner verification but is never counted as a repository secret.

Missing, invalid, inconsistent, or failed scanner reports produce `INCOMPLETE`, which takes precedence over a finding decision and is never treated as zero findings. The policy job runs with `always()` after all four scanners, fetches artifacts named for the current workflow run, and uploads a policy result even when the policy status is `FAIL` or `INCOMPLETE`; policy failure does not fail the job or gate downstream reporting. The Actions summary explicitly warns that workflow success is not a security PASS. This step does not implement AI, PDF/Notion reporting, or a final workflow conclusion; any later reporting job must run with `always()` and consume the policy artifact/output rather than infer a PASS from job success.

Run the policy unit tests locally with:

```bash
python -m unittest -v
```

## Decisions still open

- Notion database/schema and access-control model.
- Eligibility and configuration requirements for GitHub artifact attestations in the target repository.

## References

- [GitHub Actions](https://docs.github.com/en/actions)
- [GitHub Actions security hardening](https://docs.github.com/actions/learn-github-actions/security-hardening-for-github-actions)
- [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Snyk Code](https://docs.snyk.io/scan-with-snyk/snyk-code)
- [Snyk Open Source](https://docs.snyk.io/scan-with-snyk/snyk-open-source)
- [Snyk IaC](https://docs.snyk.io/scan-with-snyk/snyk-iac)
- [Snyk CLI code test command](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [Snyk CLI open-source test command](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
- [Snyk CLI IaC test command](https://docs.snyk.io/developer-tools/snyk-cli/commands/iac-test)
- [Gemini API](https://ai.google.dev/gemini-api/docs)
- [Notion API](https://developers.notion.com/reference/intro)
