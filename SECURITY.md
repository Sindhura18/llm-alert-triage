# Security

## Data handling

- Never commit real alerts, hostnames, IP addresses or usernames. The evaluation data is synthetic and `tests/test_dataset.py` fails on any IP outside the RFC 5737 documentation ranges.
- The LLM classifier pseudonymises IPs, users and host names by default (`TRIAGE_LLM_REDACT=1`). Turn it off only for a model you host yourself.
- API keys are read from the environment only. gitleaks runs as a pre-commit hook and in CI.

## Supply chain

What CI checks on every change, following OpenSSF practice:

- **Pinned dependencies.** Every GitHub Action is pinned to a full commit SHA, not a tag. Tags can be moved: trivy-action's were rewritten in a supply-chain attack in March 2026. The Docker base image is pinned by digest. Dependabot proposes updates weekly, and each one goes through CI like any other change.
- **Known vulnerabilities.** `pip-audit` checks the installed Python dependencies against the PyPI advisory database. Trivy scans the built image and fails the build on a critical or high vulnerability that has a fix.
- **SBOM.** Each image build produces a CycloneDX software bill of materials, kept as a build artifact (`sbom`).
- **Static analysis.** CodeQL (security-extended queries) runs on the Python code and on the workflows themselves. OpenSSF Scorecard rates the repository weekly. Both report to the code-scanning tab.
- **Least privilege.** Workflows get a read-only token by default; only the jobs that upload results can write security events.
- **Secrets.** gitleaks runs before each commit and over the full history in CI.
- **The container** runs as an unprivileged user and loads model files with `weights_only=True` (PyTorch) or from your own training run (joblib). Never load a model file you didn't build.

## Supported versions

Only the latest commit on `main` gets fixes.

## Reporting a problem

Please open a private security advisory on this repository rather than a public issue.
