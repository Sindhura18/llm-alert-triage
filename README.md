# llm-alert-triage

![ci](https://github.com/Sindhura18/llm-alert-triage/actions/workflows/ci.yml/badge.svg)

Triage for [Wazuh](https://wazuh.com) alerts. Each alert gets one label (`actionable`, `benign` or `needs-context`), a one-line reason and a confidence score. Classifiers are pluggable: an offline rule-based baseline, a machine-learning model and a small neural network trained on generated alerts, an LLM adapter for any OpenAI-compatible endpoint, and a cascade that only sends the hard alerts to the model. An evaluation harness scores any of them on a labelled set and fails CI if quality drops.

All data in this repo is synthetic: documentation IP ranges (RFC 5737), made-up users and `lab-*` hosts.

## Why

A SOC drowns in alerts that are individually low-value. The question for any automated triage is not "is it clever" but "how often does it close something that mattered". So the evaluation reports precision and recall per label, a confusion matrix, and **dangerous misses**: actionable alerts the classifier would have closed as benign.

## How it works

```mermaid
flowchart LR
    A[Wazuh alert JSON] --> P[Alert.from_wazuh]
    P --> C{Classifier}
    C -->|baseline| R[Rule heuristics<br/>offline, no key]
    C -->|ml| F[Feature tokens] --> T[TF-IDF +<br/>logistic regression]
    F -->|dl| D[Embeddings +<br/>1-D CNN]
    C -->|llm| L[Redact IPs / users / hosts] --> M[OpenAI-compatible<br/>chat endpoint]
    C -->|cascade| R2[Baseline] -->|confidence below threshold<br/>or needs-context| L
    R & T & D & M & R2 --> V[Verdict<br/>label + reason + confidence]
```

| Classifier | What it does | Needs |
|---|---|---|
| `baseline` | Ordered heuristics: attack rule groups, post-compromise MITRE tactics, high level, routine activity by known accounts, logins from trusted networks. First match wins; nothing matching means `needs-context`. | nothing |
| `ml` | TF-IDF over feature tokens + logistic regression, trained on generated alerts. The reason lists the tokens that pushed hardest towards the label. | `pip install -e ".[ml]"`, `alert-triage train ml` |
| `dl` | Embeddings + parallel 1-D convolutions (widths 2–4) + MLP, in PyTorch, over the same feature tokens. Reasons come from occlusion: which tokens, when removed, lower the chosen label's probability most. | `pip install -e ".[dl]"`, `alert-triage train dl` |
| `llm` | Sends the alert plus locally computed hints (is the source IP trusted? is the user a service account?) to a chat-completions endpoint and parses a JSON verdict. Retries transient errors; if the model fails, the alert becomes `needs-context` rather than being dropped. | endpoint + model |
| `cascade` | Baseline first; only alerts it is unsure about (confidence < 0.7 or `needs-context`) go to the LLM. | endpoint + model |

The estate (trusted networks, service and admin accounts) lives in [`config/triage.toml`](config/triage.toml), so the same code works in any environment.

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
alert-triage eval                       # score the baseline on the labelled set
pip install -e ".[ml]" && alert-triage train ml   # train the ML model (seconds, CPU)
pip install torch --index-url https://download.pytorch.org/whl/cpu && pip install -e ".[dl]"
alert-triage train dl                   # train the neural model (~10 s, CPU)
alert-triage compare baseline ml dl     # side-by-side on the labelled set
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

## Machine-learning classifier

The golden set is far too small to train on, so [`synth.py`](src/alert_triage/synth.py) generates labelled alerts from ten scenario families (SSH logins and failures, sudo, packages, file integrity, web, persistence, execution, host events). The label in each scenario follows the [labelling guide](docs/labelling.md) and depends on context: who the user is, where they came from, what the command does. Values are drawn at random from synthetic pools, and 3% of labels are flipped by default to mimic noisy analyst labels.

[`features.py`](src/alert_triage/features.py) turns an alert into tokens that mean the same thing in any estate. `203.0.113.10` becomes `src_external`, `deploy` becomes `user_service`, and the rule level becomes a bucket. Group, MITRE tactic and hour-of-day tokens are added, then the masked words of the description and log line. A model trained on these tokens learns "service account from outside", not "deploy from 198.51.100.77".

```bash
alert-triage train ml --samples 5000 --seed 42   # trains, scores a 20% held-out split, saves models/ml.joblib
alert-triage eval -c ml
```

### Results on the golden set

```
classifier    accuracy  macro-F1  act. recall  dangerous  ms/alert
------------------------------------------------------------------
baseline          0.73      0.73         0.82          1      0.00
ml                0.93      0.94         1.00          0      0.62
```

The ML model catches A08 (trojaned binary) and A10 (service account from outside), both of which the baseline missed, and correctly treats N02/N03/N05 as needs-context. It gets two wrong: B07 (the backup account's cron session, a service account at night) comes out actionable, and N09 (repeated `su` failures) also comes out actionable. Both errors are false alarms, not misses.

On its own held-out split of generated alerts it scores about 0.95 macro-F1. Some of the remaining errors there are the deliberately flipped labels.

**Caveat:** the generator and the golden set were written by the same person from the same labelling guide, so the golden-set score is optimistic. What it does show is that context features fix the failure modes a level-based baseline has. The real test is alerts from a different estate.

Model files are joblib pickles and are not committed (`models/` is git-ignored). Only load a model you trained yourself.

## Deep-learning classifier

[`classifiers/dl.py`](src/alert_triage/classifiers/dl.py) is a small TextCNN: token embeddings, three parallel 1-D convolutions (widths 2, 3 and 4) with max-pooling, then a two-layer head with dropout. Training uses class-weighted cross-entropy and Adam. It reads the same tokens as the ML model, but it can learn short patterns like `user_service src_external` without hand-made bigrams. It trains on a CPU in about 10 seconds. Models are saved as plain tensors and loaded with `weights_only=True`, so a model file can't run code.

Explanations use occlusion. Each token is removed in turn, and the reason lists the tokens whose removal lowers the chosen label's probability most. The method works for any model.

```bash
alert-triage train dl --samples 5000 --seed 42
alert-triage compare baseline ml dl
```

```
classifier    accuracy  macro-F1  act. recall  dangerous  ms/alert
------------------------------------------------------------------
baseline          0.73      0.73         0.82          1      0.00
ml                0.93      0.94         1.00          0      0.66
dl                0.93      0.94         1.00          0      2.83
```

That `dl` row comes from seed 42. **Over 10 training seeds on the same data, its golden-set macro-F1 averages 0.82 (range 0.73–0.94).** Every seed had zero dangerous misses. Logistic regression gives the same answer every time. So the honest conclusion is that at this data size the network buys nothing over the linear model and costs more variance and latency. That is a normal result for short, structured text with clear signals. The network should start to pay off with messier, more varied real alerts, and a seed ensemble would cut the variance. CI gates the network on zero dangerous misses and a looser macro-F1 floor (0.70).

Both learned models get the same two golden alerts wrong: B07 (a PAM session for the backup account) and N09 (repeated `su` failures). The generator has no scenario for either, so these are exactly the out-of-distribution cases the golden set is meant to catch.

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
  classifiers/       base interface, baseline, ml, dl, llm, cascade, registry
  features.py        alert -> estate-independent tokens for learned models
  synth.py           seeded generator of labelled training alerts
  redaction.py       pseudonymisation before anything leaves the network
  evaluation.py      metrics, confusion matrix, report
  cli.py             alert-triage classify | eval | compare | generate | train
config/triage.toml   example estate for the synthetic lab
data/eval/           labelled evaluation set (JSON Lines)
docs/                labelling guide
tests/               unit tests, including checks that the data stays synthetic
```

## CI

Every push and pull request runs:

- ruff and mypy (strict)
- the tests on Python 3.11–3.13, plus once without the ML extra to prove the core still works without it
- the PyTorch tests on CPU-only PyTorch
- the evaluation: score the baseline, train the ML and DL models from scratch, score them, and compare all three. Each has a quality gate: baseline macro-F1 ≥ 0.70 with at most 1 dangerous miss; ML macro-F1 ≥ 0.85 with none; DL macro-F1 ≥ 0.70 with none. The reports are attached as build artifacts and shown in the job summary.
- a Docker build
- gitleaks over the full history Locally, `pre-commit install` runs gitleaks and ruff before each commit.

## Roadmap

- [x] Classical ML classifier (TF-IDF + linear model) trained on a larger generated set, evaluated on the same golden set
- [x] Small neural classifier for comparison
- [ ] Seed ensemble for the neural classifier to cut variance
- [x] Side-by-side comparison report across classifiers
- [ ] Cascade `baseline -> ml -> llm` with tuned thresholds
- [ ] Grow the golden set and add a second labeller to measure agreement

## Limitations

The golden set is small and was labelled by one person, who also wrote the baseline. Treat the numbers as a regression floor, not a benchmark.

## Licence

[MIT](LICENSE)
