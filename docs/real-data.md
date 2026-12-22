# Real alerts: the AIT Alert Data Set

The golden set and the training data in this repo are synthetic, and the same person wrote the generator, the golden set and the baseline. To see how the classifiers hold up on alerts nobody here wrote, they are also scored on the **AIT Alert Data Set (AIT-ADS)**.

## The data

AIT-ADS is the output of a real Wazuh manager, with Suricata alerts relayed through it, reading the logs of eight simulated small-company networks for four to six days each. In each network, simulated staff send mail, browse, share files and administer servers, and one multi-step attack runs: network and service scans, WordPress scanning, directory brute forcing, a web shell, password cracking, a reverse shell, privilege escalation, and DNS exfiltration. It has 2.3 million Wazuh alerts. The log lines are real output of real software; the people are simulated.

- Data: Landauer, Skopik, Wurzenberger. *AIT Alert Data Set.* Zenodo, 2023, [doi:10.5281/zenodo.8263181](https://doi.org/10.5281/zenodo.8263181). CC BY 4.0.
- Paper: Landauer, Skopik, Wurzenberger. *Introducing a New Alert Data Set for Multi-Step Attack Analysis.* CSET 2024. [doi:10.1145/3675741.3675748](https://doi.org/10.1145/3675741.3675748).
- Per-alert labels: [ait-aecid/alert-data-set](https://github.com/ait-aecid/alert-data-set) (`alerts_csv/`).

None of it is stored in this repo. `make real-data` (or `python3 scripts/build_ait_dataset.py --stream`) downloads about 100 MB, checks the MD5 sums and writes `data/real/ait-eval.jsonl`, `data/real/ait-train.jsonl` and, for [incidents](incidents.md), every labelled evaluation alert unsampled in `data/real/ait-eval-stream.jsonl.gz`. All are git-ignored.

## Labels

The authors' label files list every alert with the attack phase it fell in and, where the log line or network flow behind it was itself labelled as attack activity, the attack step. All 2.3 million Wazuh alerts join to a label row on (time, rule description). From that:

| Label file says | Label here |
|---|---|
| an attack step (`dirb`, `wpscan`, `escalated_sudo_command`, `dnsteal`, ...) | `actionable` |
| outside every attack phase, no attack step | `benign` |
| inside an attack phase, no attack step | left out (about 1%): staff keep working during the attack, so these could be either |

There is no `needs-context` ground truth. Scoring therefore uses the triage view from `alert-triage eval`: **attacks caught** is the share of actionable alerts that reach an analyst (any label but `benign`), **noise closed** is the share of benign alerts closed, and **sent to an analyst** is the share of all alerts that reach an analyst.

## Sampling

Real alerts repeat a lot: one network raised 14,000 identical "Dovecot Authentication Success" alerts. Scoring every copy would mostly measure the few most frequent rules, so the builder keeps at most 20 alerts per (network, rule, description, label), chosen by a hash of their position, and gives each kept alert a `weight`: how many alerts it stands for. Accuracy and macro-F1 count sampled alerts, which roughly means alert *types*. The triage view is weighted, so it is about alert *volume*.

| Set | Networks | Labelled real alerts | Kept | Actionable / benign (volume) |
|---|---|---|---|---|
| `ait-eval.jsonl` | russellmitchell, santos, shaw, wardbeck | 320,489 | 1,983 | 51,593 / 268,896 |
| `ait-train.jsonl` | fox, harrison, wheeler, wilson | 2,261,202 | 2,434 | 1,719,543 / 541,659 |

No model is ever scored on a network it was trained on.

## Estate

[`config/ait.toml`](../config/ait.toml) marks the private ranges as the company's own. Every zone of the testbed, including the simulated internet the attacker works from, uses private addresses, so here "trusted network" can't tell the attacker from staff. No accounts are declared as service or admin accounts.

## Results

```bash
make eval-real
```

Scored on the four evaluation networks, 320,489 real alerts. "Dangerous" counts sampled alerts, not volume. The last column is the same model on the synthetic golden set.

| Trained on | Classifier | Attacks caught | Noise closed | Sent to analyst | Dangerous | Golden macro-F1 |
|---|---|---|---|---|---|---|
| nothing | baseline | 0.50 | 0.65 | 38% | 134 | 0.73 |
| 5,000 generated alerts | ml | 0.50 | 0.66 | 37% | 114 | 0.94 |
| 5,000 generated alerts | dl | 1.00 | 0.15 | 88% | 46 | 0.94 |
| 4 other real networks | ml | 0.55 | 1.00 | 9% | 29 | 0.22 |
| 4 other real networks | dl | 0.50 | 1.00 | 8% | 39 | 0.27 |
| real networks + generated | **ml** | **1.00** | **1.00** | **16%** | 15 | **0.90** |
| real networks + generated | dl | 1.00 | 1.00 | 16% | 12 | 0.53 |

Actionable alerts are 16% of the volume, so 16% sent to an analyst is what a perfect classifier would send.

What this shows:

- **Models trained only on generated alerts don't transfer.** The ML model scores 0.94 macro-F1 on the golden set and drops to 0.32 on real alerts. It closes half the attack volume and only two thirds of the noise. The network does the opposite: it escalates almost everything. The generator's habits (custom rule groups, RFC 5737 addresses) don't exist in a real estate. This is the caveat the README already gave; now it has a number.
- **Models trained only on real networks don't know the golden set's attacks.** AIT has no SSH brute force, rootkit or new-user alerts in its training networks, so those models score 0.22 on the golden set. Each model only knows the estate it learned from.
- **Both together work on both.** The ML model trained on four real networks plus generated alerts closes all but a sliver of the noise on unseen networks, sends 16% of alerts to an analyst, and still scores 0.90 on the golden set with no dangerous misses. CI gates this model at 0.95 attacks caught and 0.95 noise closed on real alerts.
- **The network is unstable again.** Mixed training gives it the same real-data result as the linear model but 0.53 on the golden set. The README's conclusion holds: at this data size the network buys nothing over logistic regression.

## The miss that matters

Almost all of the attack volume the real-only models miss is one event. During the DNS exfiltration in the santos network, Suricata raised 25,707 "ET INFO Observed DNS Query to .biz TLD" alerts. Staff traffic raises the same alert, and every one of those alerts looks harmless on its own. The mixed models catch it only because they learned that `.biz` queries are suspicious, which is true in this data but is not a reliable signal.

No single-alert classifier can reliably see exfiltration, because the evidence is the volume: thousands of queries from one host in an hour. Grouping alerts into incidents turns it into two tickets; see [incidents.md](incidents.md).

## Other findings from real data

- Suricata alerts relayed by Wazuh name the source `data.src_ip`, not `data.srcip`. `Alert.from_wazuh` now reads both.
- Alerts exported from the `wazuh-alerts-*` index carry `@timestamp` instead of `timestamp`, so every alert used to fall in `hour_unknown`. Both are read now.
- With only two labels in the training data, scikit-learn keeps one row of weights instead of one per label, and the ML model's explanation code crashed. Fixed.
