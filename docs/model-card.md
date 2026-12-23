# Model card: alert-triage ML classifier

This follows the structure of *Model Cards for Model Reporting* (Mitchell et al., 2019). It covers the model this project recommends: the `ml` classifier trained on four AIT networks plus 5,000 generated alerts. The other classifiers are summarised at the end. The data behind it is described in [datasheet.md](datasheet.md).

## Model details

| | |
|---|---|
| Task | Label one Wazuh alert `actionable`, `benign` or `needs-context`, with a reason and a confidence |
| Type | TF-IDF (unigrams and bigrams, `min_df=2`) over estate-independent feature tokens, then multinomial logistic regression (`C=4.0`, balanced class weights) |
| Input | One Wazuh alert as written to `alerts.json` or exported from the indexer. Raw IPs, users and hosts are replaced by what they mean in the estate (`src_external`, `user_service`...) before the model sees them ([`features.py`](../src/alert_triage/features.py)). |
| Output | Label, confidence (the predicted class's probability), and a reason listing the tokens that pushed hardest towards that label |
| Code | [`classifiers/ml.py`](../src/alert_triage/classifiers/ml.py) |
| Training | `alert-triage train ml --config config/ait.toml --train-data data/real/ait-train.jsonl --add-generated` (seed 42, a few seconds on a laptop CPU) |
| Version | llm-alert-triage 0.1.0; the model file is built locally and never committed |
| Licence | MIT (code); training data licences in the datasheet |
| Author | D Sindhura, as a personal project |

## Intended use

- **Primary use:** first-pass triage of SIEM alerts, so analysts see likely attacks first and spend less time on routine noise. A human makes every decision that matters, and each verdict carries its reason.
- **Users:** SOC analysts and detection engineers running Wazuh, who will retrain it on labelled alerts from their own estate.
- **Deployment:** next to the Wazuh manager, through the integration, the watcher or the HTTP API (see the README). It needs no network access.

## Out of scope

- **Closing alerts with no human review.** The model has no measured false-negative bound for your estate. Use it to order work, not to skip it, until you have scored it on your own labelled alerts.
- **Judging people.** Verdicts are about events, not about the users named in them, and they are no evidence of anyone's intent.
- **Estates unlike the training data** (Windows-heavy fleets, cloud audit logs, OT networks) without retraining. It has only seen Linux syslog, web logs and Suricata.
- **Detection.** It triages alerts Wazuh has already raised; it finds nothing Wazuh didn't alert on.

## Factors

Performance varies with:
- **The estate:** network layout, which accounts exist, what's normal. This is why features are estate-independent tokens and the estate is described in a config file.
- **The alert sources:** which Wazuh rules and decoders fire.
- **The attack type:** single-alert evidence versus evidence that only shows in volume over time.

The evaluation reports results per network and keeps networks the model trained on out of scoring.

## Metrics

- **Attacks caught:** the share of actionable alert *volume* that reaches an analyst (any label but `benign`). This is the safety metric.
- **Noise closed:** the share of benign volume labelled `benign`. This is the workload metric.
- **Sent to an analyst:** the share of all alerts not closed.
- **Dangerous misses:** actionable alerts labelled `benign`, counted on the sampled set. They are listed by ID in every report.
- **Macro-F1** on the golden set, for the three-label task including `needs-context`.

CI fails the build if the model drops below **0.95 attacks caught** or **0.95 noise closed** on real alerts, or below **0.85 macro-F1** on the golden set (or makes more than one dangerous miss there).

## Evaluation data

- **Real:** the AIT Alert Data Set, networks russellmitchell, santos, shaw and wardbeck: 320,489 labelled Wazuh alerts, none of them seen in training. Repetitive alerts are sampled and weighted (1,983 kept) so metrics reflect volume.
- **Golden:** 30 hand-labelled synthetic alerts covering the three labels.

## Training data

- **Real:** the AIT networks fox, harrison, wheeler and wilson. 2,434 alerts were sampled from 2,261,202 labelled ones.
- **Generated:** 5,000 alerts from [`synth.py`](../src/alert_triage/synth.py), with 3% of labels flipped on purpose to mimic noisy analyst labels.

Details, labelling and known issues are in [datasheet.md](datasheet.md).

## Quantitative analyses

### Per network (real alerts, none seen in training)

| Network | Alerts | Attack alerts | Attacks caught | Noise closed | Sent to analyst | Dangerous (sampled) |
|---|---|---|---|---|---|---|
| russellmitchell | 40,634 | 7,683 | 0.999 | 1.000 | 18.9% | 4 |
| santos | 124,710 | 33,473 | 1.000 | 1.000 | 26.8% | 7 |
| shaw | 67,771 | 5,198 | 1.000 | 1.000 | 7.7% | 1 |
| wardbeck | 87,374 | 5,239 | 0.999 | 1.000 | 6.0% | 3 |
| **all four** | **320,489** | **51,593** | **1.00** | **1.00** | **16.1%** | **15** |

Attack alerts are 16% of the volume, so 16.1% sent to an analyst is close to what a perfect classifier would send. Dangerous misses are low-volume alert types: they barely move the weighted rates but are listed in every report.

### Against the alternatives

| Model | Attacks caught (real) | Noise closed (real) | Golden macro-F1 |
|---|---|---|---|
| baseline rules (no training) | 0.50 | 0.65 | 0.73 |
| ml, generated alerts only | 0.50 | 0.66 | 0.94 |
| ml, real networks only | 0.55 | 1.00 | 0.22 |
| **ml, real + generated (this card)** | **1.00** | **1.00** | **0.90** |

### Grouped into incidents

All 320,489 alerts grouped by source and time ([incidents.md](incidents.md)): 51,609 escalated alerts become 31 tickets, 24 of 25 attack incidents are caught, and 99.9% of noise incidents are closed.

### Stability

Logistic regression is deterministic for a given seed and data. The small neural network (`dl`) is not: its golden-set macro-F1 ranges from 0.73 to 0.94 over 10 seeds. That is one reason this card recommends the linear model.

## Ethical considerations

- **Missed attacks are the main harm.** A `benign` on a real attack hides it. Mitigations: the safety metric is gated in CI, dangerous misses are listed by ID, and `needs-context` exists so the model can defer instead of guessing.
- **Automation bias.** A confident, well-worded reason can make analysts trust a wrong verdict. Every reason names the evidence tokens, so it can be checked.
- **Monitoring data about people.** Alerts name employees' accounts and hosts. The ML model runs locally and never sends data out. The optional LLM classifier pseudonymises identifiers first. Verdicts should feed security work, not performance management.
- **Adversaries.** Attackers write some of the input. This model doesn't follow instructions, so it can't be prompt-injected. It can still be evaded by attacks that look like noise; see the DNS exfiltration in [real-data.md](real-data.md). The optional LLM classifier reads text and so can be targeted; it has its own defences.

## Caveats and recommendations

- **The real data is a testbed:** real software and logs, but simulated staff and one scripted attack per network. Expect lower numbers on a real estate.
- **Labels come from the dataset authors' attack timelines.** About 1% of alerts in attack windows are ambiguous and left out, and Suricata's duplicate "IDS event." alerts carry no attack label.
- **The golden set is 30 alerts** written by the person who wrote the generator and the baseline. Treat it as a regression floor, not a benchmark.
- **Before relying on it:** label a few hundred of your own alerts, score them with `alert-triage eval --dataset`, retrain with `--train-data`, and keep the CI gates.

## Risk management (NIST AI RMF 1.0)

How the project lines up with the four functions of the [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework):

| Function | In this project |
|---|---|
| **Govern** | intended and out-of-scope uses (this card); a human decides; MIT licence and data licences recorded |
| **Map** | context and factors above; datasheet for every dataset; known failure modes (volume-only attacks, out-of-distribution alerts) documented |
| **Measure** | safety and workload metrics on unseen real networks, per network; golden-set regression floor; seed variance reported; injection tests for the LLM path |
| **Manage** | CI quality gates block a release that regresses; `needs-context` and guardrails keep humans in the loop; models never committed, always rebuilt from pinned data |
