# llm-alert-triage

![ci](https://github.com/Sindhura18/llm-alert-triage/actions/workflows/ci.yml/badge.svg)

Triage for [Wazuh](https://wazuh.com) alerts. Each alert gets one label (`actionable`, `benign` or `needs-context`), a one-line reason and a confidence score. Classifiers are pluggable: an offline rule-based baseline, a machine-learning model and a small neural network trained on generated alerts, an LLM adapter for any OpenAI-compatible endpoint, and a cascade that only sends the hard alerts to the model. It runs in real time against a live Wazuh manager, either as an integration that writes verdicts back as Wazuh alerts or as a watcher on `alerts.json`. One command (`make lab`) starts a complete lab where real log events become real Wazuh alerts that are triaged as they fire. An evaluation harness scores every classifier on a labelled set and fails CI if quality drops, and the classifiers are also scored on **real Wazuh alerts** from a public data set: 320,000 alerts from four simulated company networks, none of which they were trained on ([results](#real-alerts)).

All data in this repo is synthetic: documentation IP ranges (RFC 5737), made-up users and `lab-*` hosts. The real alerts are downloaded on demand and never committed.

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

## Run it

Everything runs offline. No API key is needed unless you pick the LLM classifier.

### 1. Live lab: real Wazuh, real alerts, triaged as they fire

Needs Docker (Docker Desktop, or `brew install colima docker docker-compose && colima start --cpu 4 --memory 4`).

```bash
git clone https://github.com/Sindhura18/llm-alert-triage.git && cd llm-alert-triage
make lab        # builds and starts the lab, then follows verdicts live (Ctrl-C to stop following)
```

`make lab` starts four containers:

| Container | What it does |
|---|---|
| `wazuh` | A stock Wazuh 4.14.5 manager with the [lab rules](lab/lab_rules.xml), the triage [integration](wazuh/integrations/custom-alert-triage.py) and two monitored log files |
| `traffic` | Writes log lines into those files: SSH logins and brute forces, sudo, account changes, web scans, SQL injection, a web shell. These are log lines, not alerts; Wazuh decodes them and decides what to alert on, as it would for a real server |
| `api` | The triage API with the ML model built in |
| `feed` | Follows Wazuh's `alerts.json` and prints each alert and its verdict as they happen |

For every alert of level 3 or above, Wazuh calls the API, and the verdict comes back into Wazuh as a new alert (rules 111001/111002/111003). The API also groups alerts into [incidents](#incidents) as they arrive. The first escalated alert of an incident is a **new ticket** at full level (111012/111013). Later alerts of that ticket drop to a low level (111010/111011), so one attack is one loud alert. Example output, times in your local zone:

```
11:48:02  alert              lab-db-01   rule 5763 (level 10)  sshd: brute force trying to get access to the system. Authentication failed.
11:48:03  NEEDS-CONTEXT 0.84  lab-db-01   rule 5763 (level 10)  sshd: brute force trying to get access to the system. Authentication failed.
          top signals: failed, password for, password  [ml]
11:48:04  alert              lab-db-01   rule 110101 (level 12)  sshd: successful login after brute force from the same source
11:48:05  ACTIONABLE    0.94  lab-db-01   rule 110101 (level 12)  sshd: successful login after brute force from the same source
          top signals: level_critical, level_critical src_external, successful login  [ml]
11:48:46  BENIGN        0.98  lab-db-01   rule 5715 (level 3)  sshd: authentication success.
          top signals: level_low src_trusted, src_trusted, src_trusted user_admin  [ml]
11:49:47  ACTIONABLE    0.84  lab-01      rule 5715 (level 3)  sshd: authentication success.
          top signals: src_external user_service, user_service, level_low src_external  [ml]
```

Other lab commands:

```bash
make lab-attack S=web_shell     # fire one scenario now (see: docker compose -f lab/compose.yml run --rm traffic python3 /lab/traffic.py list)
make lab-feed                   # follow the feed again
make lab-test                   # end-to-end check: fire six scenarios, expect the right verdicts and one ticket per web shell
make lab-down                   # stop and delete the lab
open http://127.0.0.1:8080/metrics   # verdict and ticket counters from the API
```

`make lab` takes your Mac's time zone for "night" and "maintenance window" features. Override it with `TRIAGE_TIMEZONE=Europe/Berlin make lab`. To run the lab with an LLM instead, set `TRIAGE_CLASSIFIER=llm` (or `cascade`) and the `TRIAGE_LLM_*` variables before `make lab`.

**Something the lab found.** Stock rule 5763 (SSH brute force) suppresses itself for 60 seconds after firing, for *every* source address. A second brute force from another address within that minute raises nothing, so a "success after brute force" correlation misses it too. The lab rules override 5763 to suppress per source address instead. One gap remains, and the same thing happens with the stock rule 40112: after one success-after-brute-force correlation fires, Wazuh doesn't correlate a second one from a different address within the same window.

### 2. On your own Wazuh manager

The same pieces, installed on a manager you run. Pick one of the two ways in.

**A. Integration: verdicts become Wazuh alerts** (what the lab does).

```bash
# on the manager, as root (needs Python 3.11+; on older hosts run the API in Docker: docker compose up -d)
git clone https://github.com/Sindhura18/llm-alert-triage.git /opt/llm-alert-triage
cd /opt/llm-alert-triage && make setup train
useradd --system alert-triage && chown -R alert-triage /opt/llm-alert-triage
cp deploy/alert-triage-api.service /etc/systemd/system/ && systemctl enable --now alert-triage-api

install -o root -g wazuh -m 750 wazuh/integrations/custom-alert-triage* /var/ossec/integrations/
install -o wazuh -g wazuh -m 660 wazuh/alert_triage_rules.xml /var/ossec/etc/rules/
# add wazuh/ossec.conf.snippet.xml inside <ossec_config> in /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
alert-triage feed            # optional: watch verdicts live on the manager
```

The snippet triages alerts of level 7 and above. Change `<level>`, or use `<group>` / `<rule_id>`, to choose what gets triaged. The integration skips its own verdicts, so nothing loops. Failures are logged to `/var/ossec/logs/integrations.log` and never block Wazuh.

**B. Watcher: verdicts go to a file.** Follows `/var/ossec/logs/alerts/alerts.json`, survives the daily rotation, and appends one JSON verdict per alert to `/var/log/alert-triage/triage.json` for Filebeat, a SIEM or a script.

```bash
cp deploy/alert-triage-watch.service /etc/systemd/system/ && systemctl enable --now alert-triage-watch
# or in Docker: cp .env.example .env, set WAZUH_GID, then
docker compose --profile watch up -d
```

Before either, edit [`config/triage.toml`](config/triage.toml) with your trusted networks, service accounts, admins and time zone, then retrain (`make clean train`). The models judge "external" and "service account" from that file.

### 3. The API on its own

```bash
make setup train serve      # http://127.0.0.1:8080
```

| Endpoint | |
|---|---|
| `POST /v1/classify` | one Wazuh alert object, or `{"alerts": [...]}` (up to 500) |
| `GET /healthz` | status, classifier, uptime |
| `GET /metrics` | Prometheus counters per label |

Set `TRIAGE_API_TOKEN` to require `Authorization: Bearer <token>`. The API binds to `127.0.0.1` by default; put it behind a TLS reverse proxy if anything else needs to reach it.

### Development

```bash
make setup test     # pytest
make lint           # ruff + mypy --strict
make help           # everything else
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
classifier    accuracy  macro-F1  act. recall  dangerous  caught  closed  analyst  ms/alert
-------------------------------------------------------------------------------------------
baseline          0.73      0.73         0.82          1    0.91    0.70      67%      0.00
ml                0.93      0.94         1.00          0    1.00    0.90      70%      0.61
```

`caught`, `closed` and `analyst` are the triage view: the share of actionable alerts that reach an analyst (any label but benign), the share of benign alerts closed, and the share of all alerts sent to an analyst.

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
classifier    accuracy  macro-F1  act. recall  dangerous  caught  closed  analyst  ms/alert
-------------------------------------------------------------------------------------------
baseline          0.73      0.73         0.82          1    0.91    0.70      67%      0.00
ml                0.93      0.94         1.00          0    1.00    0.90      70%      0.61
dl                0.93      0.94         1.00          0    1.00    0.90      70%      2.83
```

That `dl` row comes from seed 42. **Over 10 training seeds on the same data, its golden-set macro-F1 averages 0.82 (range 0.73–0.94).** Every seed had zero dangerous misses. Logistic regression gives the same answer every time. So the honest conclusion is that at this data size the network buys nothing over the linear model and costs more variance and latency. That is a normal result for short, structured text with clear signals. The network should start to pay off with messier, more varied real alerts, and a seed ensemble would cut the variance. CI gates the network on zero dangerous misses and a looser macro-F1 floor (0.70).

Both learned models get the same two golden alerts wrong: B07 (a PAM session for the backup account) and N09 (repeated `su` failures). The generator has no scenario for either, so these are exactly the out-of-distribution cases the golden set is meant to catch.

## Real alerts

The golden set and the generator were written by the same person, so their scores are optimistic. The [AIT Alert Data Set](https://doi.org/10.5281/zenodo.8263181) (Landauer, Skopik and Wurzenberger, CC BY 4.0) is 2.3 million alerts from a real Wazuh manager, with Suricata alerts relayed through it, reading the logs of eight simulated company networks. Staff do their normal work there, and one multi-step attack runs in each network: scans, WordPress exploitation, a web shell, password cracking, privilege escalation and DNS exfiltration. The authors' per-alert files say which alerts came from attack activity. Those become `actionable` and alerts outside every attack phase become `benign`.

```bash
make real-data    # download ~100 MB, build data/real/ait-eval.jsonl, ait-train.jsonl and the full stream
make eval-real    # score models trained on generated alerts, then on real networks + generated
```

Four networks are for evaluation only and the other four for training. Repeated alerts are sampled and weighted, so the triage view measures alert volume. On the evaluation networks (320,489 real alerts, 16% of them from the attack):

| Trained on | Classifier | Attacks caught | Noise closed | Sent to analyst | Golden macro-F1 |
|---|---|---|---|---|---|
| nothing | baseline | 0.50 | 0.65 | 38% | 0.73 |
| generated alerts | ml | 0.50 | 0.66 | 37% | 0.94 |
| 4 other real networks | ml | 0.55 | 1.00 | 9% | 0.22 |
| real networks + generated | **ml** | **1.00** | **1.00** | **16%** | **0.90** |

The model trained only on generated alerts loses everything it showed on the golden set. The model trained only on real networks has never seen the golden set's attack types. Trained on both, it works on both. CI checks that model on real alerts (at least 0.95 caught and 0.95 closed) and on the golden set.

Almost all of the attack volume the real-only model misses is one DNS exfiltration: 25,707 "Observed DNS Query to .biz TLD" alerts that each look exactly like staff traffic. Only their number gives them away, and no single-alert classifier sees that. Grouping, below, does. The method, the DL results and the other findings are in [docs/real-data.md](docs/real-data.md). Running on real data also fixed three bugs:
- Suricata's `src_ip` wasn't read.
- Indexer exports carry `@timestamp`, which wasn't parsed.
- The ML model crashed explaining itself when trained on only two labels.

## Incidents

Even a perfect per-alert classifier hands an analyst every alert of an attack: a WordPress scan raises 7,700 in a minute. `alert-triage incidents` groups alerts into incidents and counts **tickets**, one per escalated incident.

- **Key:** alerts are grouped by source IP on any host, or by host and user when there is no source IP.
- **Closing:** an incident closes after 30 minutes of quiet, and a quiet incident also closes after an hour.
- **Verdict:** an incident takes its most severe alert's verdict.

```bash
make incidents    # all 320,489 real alerts from the evaluation networks, grouped
```

| Trained on | Classifier | Alerts to analyst | Tickets | Attack incidents caught | Noise incidents closed |
|---|---|---|---|---|---|
| nothing | baseline | 120,513 | 7,779 | 11 of 25 | 14% |
| real networks + generated | **ml** | **51,609** | **31** | **24 of 25** | **99.9%** |

With the best model, 51,609 alerts become 31 tickets: 24 for the four attacks and 7 false. The DNS exfiltration is two tickets. Grouping doesn't rescue a weak classifier: the baseline still raises 7,779 tickets. A volume check ("ten times louder than usual") was tried and dropped: the exfiltration runs steadily from the first hour of the data, so nothing marks it as louder than usual. CI gates the ML model at ≥ 0.95 attack incidents caught and ≤ 50 tickets. Details and the findings behind the rules are in [docs/incidents.md](docs/incidents.md).

**Live.** `serve`, `watch` and `classify` group alerts the same way as they arrive; the offline scoring runs through the same code. Each verdict carries an `incident` block:

```json
"incident": {"id": "5f0c2a91-20261222T101503", "key": ["*", "203.0.113.10"], "alerts": 3, "label": "actionable", "status": "in-ticket"}
```

| `status` | Meaning | Wazuh rule (actionable / needs-context) |
|---|---|---|
| `new-ticket` | this alert made the incident a ticket | 111012 (12) / 111013 (7) |
| `raised` | this alert raised a needs-context ticket to actionable | 111012 (12) |
| `in-ticket` | more of an open ticket | 111010 (5) / 111011 (4) |
| `quiet` | the incident isn't a ticket | 111003 (3) |

Every verdict is still in Wazuh, just at a lower level once its ticket is open. `/metrics` counts tickets. Tune it with `--incident-gap` and `--incident-max-span` (minutes), or turn it off with `--no-incidents` or `TRIAGE_INCIDENTS=off`. Grouping state lives in memory: a restart starts fresh, and with several API workers each groups only the alerts it sees.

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
  incidents.py       group alerts into incidents, score tickets
  service.py         alerts.json follower and HTTP API
  cli.py             alert-triage classify | watch | feed | serve | eval | incidents | compare | generate | train
config/triage.toml   example estate for the synthetic lab
config/ait.toml      estate for the AIT Alert Data Set
lab/                 live lab: Wazuh image, lab rules, traffic generator, compose, smoke test
wazuh/               integration script, verdict rules, ossec.conf snippet
deploy/              systemd units for a native install
data/eval/           labelled evaluation set (JSON Lines)
docs/                labelling guide, real-data and incident method and results
scripts/             AIT Alert Data Set builder, Wazuh rule checks
tests/               unit tests, including checks that the data stays synthetic
```

## CI

Every push and pull request runs:

- ruff and mypy (strict)
- the tests on Python 3.11–3.13, plus once without the ML extra to prove the core still works without it
- the PyTorch tests on CPU-only PyTorch
- the evaluation: score the baseline, train the ML and DL models from scratch, score them, and compare all three. Each has a quality gate: baseline macro-F1 ≥ 0.70 with at most 1 dangerous miss; ML macro-F1 ≥ 0.85 with none; DL macro-F1 ≥ 0.70 with none. The reports are attached as build artifacts and shown in the job summary.
- real alerts: download the AIT Alert Data Set (cached), score a model trained on generated alerts only, then train on four real networks plus generated alerts and gate it on the other four (attacks caught and noise closed ≥ 0.95) and on the golden set; then group every evaluation alert into incidents and gate the tickets (attack incidents caught ≥ 0.95, at most 50 tickets)
- a Docker build, the offline eval inside the image, and an API smoke test against the running container
- the live lab: real Wazuh manager, scenarios fired as log lines, and a check that each produces the expected verdict alert through the integration
- the verdict rules loaded into a real Wazuh manager (4.14.5): syntax check, then `wazuh-logtest` confirms each label fires its rule; the integration script is run with Wazuh's bundled Python
- gitleaks over the full history Locally, `pre-commit install` runs gitleaks and ruff before each commit.

## Roadmap

- [x] Classical ML classifier (TF-IDF + linear model) trained on a larger generated set, evaluated on the same golden set
- [x] Small neural classifier for comparison
- [ ] Seed ensemble for the neural classifier to cut variance
- [x] Side-by-side comparison report across classifiers
- [ ] Cascade `baseline -> ml -> llm` with tuned thresholds
- [x] Run against a live Wazuh manager: integration, watcher, API, live lab
- [x] Score on real alerts (AIT Alert Data Set) from networks the models never saw
- [x] Group alerts per source and host over time, so floods like DNS exfiltration are one ticket
- [ ] Grow the golden set and add a second labeller to measure agreement

## Limitations

The golden set is small and was labelled by one person, who also wrote the baseline and the generator. Treat the numbers as a regression floor, not a benchmark. The real-alert results are closer to the truth but come from a testbed: real software and real logs, but simulated people, and one attack per network.

The learned models pick up the generator's habits. For example, `group_custom` is a strong "actionable" signal because most custom rules in the generator are attack detections. Before trusting them on your alerts, label a few hundred of your own (same format as `data/eval/golden.jsonl`), score them with `alert-triage eval --dataset`, and train on them with `alert-triage train ml --train-data`.

## Licence

[MIT](LICENSE)
