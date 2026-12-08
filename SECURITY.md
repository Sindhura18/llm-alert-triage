# Security

## Data handling

- Never commit real alerts, hostnames, IP addresses or usernames. The evaluation data is synthetic and `tests/test_dataset.py` fails on any IP outside the RFC 5737 documentation ranges.
- The LLM classifier pseudonymises IPs, users and host names by default (`TRIAGE_LLM_REDACT=1`). Turn it off only for a model you host yourself.
- API keys are read from the environment only. gitleaks runs as a pre-commit hook and in CI.

## Reporting a problem

Please open a private security advisory on this repository rather than a public issue.
