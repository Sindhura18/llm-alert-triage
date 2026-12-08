# Labelling guide

How alerts in `data/eval/` are labelled. Apply the first rule that fits.

## Labels

**actionable**: an analyst should start an investigation or containment now.

- Evidence of compromise: web shell in use, trojaned binary, malware hit, tunnelling tool, persistence (new keys, cron, privileged group membership).
- Defence evasion: logging or auditing stopped, history cleared.
- A valid login that breaks a policy the estate guarantees, for example a service account logging in interactively from outside.

**benign**: expected activity; closing it without a look is safe.

- Maintenance by automation or known admins inside expected patterns (package installs, service restarts, scheduled jobs).
- Logins by known accounts from trusted networks with the usual method.
- Internet background noise that failed: scans for software the host doesn't run, single attempts on non-existent users.
- Side effects of a change already explained by another alert (a binary checksum change right after its package upgrade).

**needs-context**: the alert alone can't decide it; name what the analyst must check.

- Could be legitimate or malicious depending on a ticket, a person or a log the alert doesn't include: new users, unusual login locations, sudo by someone not on the admin list, config file changes outside maintenance, new listening ports.
- Attack attempts whose outcome is unknown: a brute force or scan where you must check whether anything succeeded.

## Rules of thumb

- Label what an analyst should do, not how severe the rule is. A level 3 login can be actionable; a level 10 scan can be noise.
- Every example needs a `rationale` that says why, in one sentence. For `needs-context`, say what to check.
- Use only synthetic values: IPs from `192.0.2.0/24` (internal lab), `198.51.100.0/24` and `203.0.113.0/24` (external), made-up users and `lab-*` hosts. `tests/test_dataset.py` enforces the IP ranges.

## Record format

One JSON object per line:

```json
{"id": "A01", "label": "actionable", "rationale": "...", "alert": { "rule": {...}, "agent": {...}, "data": {...}, "full_log": "..." }}
```

`alert` is a Wazuh alert document as written to `alerts.json`.
