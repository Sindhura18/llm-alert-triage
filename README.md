# llm-alert-triage

![ci](https://github.com/Sindhura18/llm-alert-triage/actions/workflows/ci.yml/badge.svg)

Triage for [Wazuh](https://wazuh.com) alerts. Each alert gets one label (`actionable`, `benign` or `needs-context`), a one-line reason and a confidence score. Classifiers are pluggable: an offline rule-based baseline, an LLM adapter for any OpenAI-compatible endpoint, and a cascade that only sends the hard alerts to the model. An evaluation harness scores any of them on a labelled set and fails CI if quality drops.

All data in this repo is synthetic: documentation IP ranges (RFC 5737), made-up users and `lab-*` hosts.

## Why

A SOC drowns in alerts that are individually low-value. The question for any automated triage is not "is it clever" but "how often does it close something that mattered". So the evaluation reports precision and recall per label, a confusion matrix, and **dangerous misses**: actionable alerts the classifier would have closed as benign.

## How it works

```mermaid
flowchart LR
    A[Wazuh alert JSON] --> P[Alert.from_wazuh]
    P --> C{Classifier}
    C -->|baseline| R[Rule heuristics<br/>offline, no key]
    C -->|llm| L[Redact IPs / users / hosts] --> M[OpenAI-compatible<br/>chat endpoint]
    C -->|cascade| R2[Baseline] -->|confidence below threshold<br/>or needs-context| L
    R & M & R2 --> V[Verdict<br/>label + reason + confidence]
```

| Classifier | What it does | Needs |
|---|---|---|
| `baseline` | Ordered heuristics: attack rule groups, post-compromise MITRE tactics, high level, routine activity by known accounts, logins from trusted networks. First match wins; nothing matching means `needs-context`. | nothing |
| `llm` | Sends the alert plus locally computed hints (is the source IP trusted? is the user a service account?) to a chat-completions endpoint and parses a JSON verdict. Retries transient errors; if the model fails, the alert becomes `needs-context` rather than being dropped. | endpoint + model |
| `cascade` | Baseline first; only alerts it is unsure about (confidence < 0.7 or `needs-context`) go to the LLM. | endpoint + model |

The estate (trusted networks, service and admin accounts) lives in [`config/triage.toml`](config/triage.toml), so the same code works in any environment.

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
alert-triage eval                       # score the baseline on the labelled set
alert-triage classify alerts.json       # label alerts, one JSON object per line
pytest                                  # unit tests
```

Or with Docker:

```bash
docker build -t llm-alert-triage .
docker run --rm llm-alert-triage eval
```

## Evaluation

`alert-triage eval` runs a classifier over [`data/eval/golden.jsonl`](data/eval/golden.jsonl) (30 hand-labelled synthetic alerts: 11 actionable, 10 benign, 9 needs-context; see [labelling guide](docs/labelling.md)) and prints:

- precision, recall, F1 and support per label
- accuracy and macro-F1
- a confusion matrix (rows = true label, columns = predicted)
- dangerous misses (actionable → benign) and every misclassified alert with the classifier's reason

Quality gates turn it into a CI check:

```bash
alert-triage eval --min-macro-f1 0.70 --max-dangerous-misses 1 --min-actionable-recall 0.8 --json reports/baseline.json
```

### Baseline results

```
label           precision    recall        f1   support
actionable           0.82      0.82      0.82        11
benign               0.70      0.70      0.70        10
needs-context        0.67      0.67      0.67         9

accuracy: 0.73    macro-F1: 0.73
dangerous misses (actionable -> benign): 1  A10

confusion matrix (rows = true, columns = predicted)
                    actionable         benign  needs-context
actionable                   9              1              1
benign                       1              7              2
needs-context                1              2              6
```

The misses are the interesting part:

- **A10** (dangerous miss): a service account logs in with a password from an external IP. Wazuh rates a successful SSH login at level 3, so the baseline closes it as informational. Context, not severity, makes it actionable.
- **A08**: rootcheck reports a trojaned `/bin/ps` at level 7 with no MITRE mapping. The evidence is in `full_log`, which the heuristics don't read.
- **B05**: an internet scanner hitting `/wp-login.php` with 404s. Wazuh tags web 400s with the `attack` group, so the baseline raises it.
- **N02, N03, N05**: a new user, an admin logging in from an unusual IP, sudo by someone not on the admin list. Each needs a human to check a ticket or ask a question; the baseline is either too alarmed or too relaxed.

These are the gaps the LLM and learned classifiers should close. Any new classifier is judged against this floor.

## LLM classifier

Configured entirely by environment variables; no vendor is assumed.

| Variable | Meaning |
|---|---|
| `TRIAGE_LLM_BASE_URL` | base URL of an OpenAI-compatible API, e.g. `http://localhost:8000/v1` |
| `TRIAGE_LLM_MODEL` | model name the server expects |
| `TRIAGE_LLM_API_KEY` | bearer token (optional for local servers) |
| `TRIAGE_LLM_REDACT` | `1` (default) pseudonymises IPs, users and host names; `0` sends them as-is |
| `TRIAGE_LLM_TIMEOUT` | request timeout in seconds (default 30) |

```bash
export TRIAGE_LLM_BASE_URL=http://localhost:8000/v1 TRIAGE_LLM_MODEL=<model>
alert-triage eval -c llm
alert-triage eval -c cascade
```

With redaction on, `203.0.113.10` becomes `IP_1`, `alice` becomes `USER_1` and so on, consistently within one alert, so the model can still see that the same address appears twice. Facts that need the real values (is this IP internal? is this a service account?) are computed locally and sent as `hints`. The prompt is in [`src/alert_triage/prompts/triage.txt`](src/alert_triage/prompts/triage.txt).

The adapter's tests run against a local fake server, so CI never needs a key.

## Project layout

```
src/alert_triage/
  models.py          Alert, Label, Verdict
  config.py          estate config (trusted networks, accounts)
  classifiers/       base interface, baseline, llm, cascade, registry
  redaction.py       pseudonymisation before anything leaves the network
  evaluation.py      metrics, confusion matrix, report
  cli.py             alert-triage classify | eval
config/triage.toml   example estate for the synthetic lab
data/eval/           labelled evaluation set (JSON Lines)
docs/                labelling guide
tests/               unit tests, including checks that the data stays synthetic
```

## CI

Every push and pull request runs ruff and mypy (strict), the tests on Python 3.11–3.13, the baseline evaluation with quality gates (the report is attached as a build artifact and shown in the job summary), a Docker build, and gitleaks over the full history. Locally, `pre-commit install` runs gitleaks and ruff before each commit.

## Roadmap

- [ ] Classical ML classifier (TF-IDF + linear model) trained on a larger generated set, evaluated on the same golden set
- [ ] Small neural classifier for comparison
- [ ] Side-by-side comparison report across classifiers
- [ ] Grow the golden set and add a second labeller to measure agreement

## Limitations

The golden set is small and was labelled by one person, who also wrote the baseline. Treat the numbers as a regression floor, not a benchmark.

## Licence

[MIT](LICENSE)
