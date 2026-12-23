# Datasheet: the data behind alert-triage

This follows the questions in *Datasheets for Datasets* (Gebru et al., 2021) for each dataset the project trains or scores on. The model that uses them is described in [model-card.md](model-card.md).

| Dataset | Where | Records | Labels (actionable / benign / needs-context) | Used for |
|---|---|---|---|---|
| Golden set | `data/eval/golden.jsonl` (in the repo) | 30 | 11 / 10 / 9 | scoring every classifier; CI regression floor |
| Generated alerts | built by `alert-triage generate` / `train` | 5,000 by default | 1,214 / 2,277 / 1,509 (seed 42, 3% flipped) | training |
| AIT evaluation set | `data/real/ait-eval.jsonl` (built, git-ignored) | 1,983 kept, standing for 320,489 | 51,593 / 268,896 by volume | scoring on real alerts |
| AIT training set | `data/real/ait-train.jsonl` (built, git-ignored) | 2,434 kept, standing for 2,261,202 | 1,719,543 / 541,659 by volume | training |
| AIT alert stream | `data/real/ait-eval-stream.jsonl.gz` (built, git-ignored) | 320,489 | as the evaluation set, unsampled | incident grouping |

## Motivation

- **Why do they exist?** To measure whether an alert classifier helps a SOC, on alerts with known ground truth.
  - The golden set covers the hard cases: alerts whose label depends on context, not severity.
  - The generated alerts give the learned models enough examples.
  - The AIT sets test everything on real software output that nobody in this project wrote.
- **Who made them?**
  - The golden set and the generator: D Sindhura, for this project.
  - AIT-ADS: Landauer, Skopik and Wurzenberger (AIT Austrian Institute of Technology). Only the conversion and sampling are this project's.
- **Funding:** none; this is a personal project.

## Composition

- **What is an instance?** One Wazuh alert document, as Wazuh writes it to `alerts.json`, plus:
  - a `label`
  - a one-line `rationale`
  - for sampled sets, a `weight`: how many real alerts it stands for
- **Golden set and generated alerts:** Linux hosts. They cover SSH logins and failures, sudo, package changes, file integrity, web access, persistence, command execution and host events. All values are synthetic:
  - IPs from the RFC 5737 documentation ranges (`192.0.2.0/24` internal, `198.51.100.0/24` and `203.0.113.0/24` external)
  - made-up users
  - `lab-*` host names
  - `tests/test_dataset.py` enforces the IP ranges and the absence of email addresses in the golden set.
- **AIT sets:** Wazuh alerts, with Suricata alerts relayed through it, from eight simulated small-company networks over four to six days each. There are 2.3 million alerts in all. The four evaluation and four training networks don't overlap.
- **Missing or excluded data:**
  - AIT alerts inside an attack phase but not linked to an attack step (about 1%) are left out, because they could be either.
  - AMiner alerts in the AIT label files have no Wazuh counterpart and aren't used.
  - There is no `needs-context` ground truth in AIT.
- **Duplicates:** Suricata events reach Wazuh twice, from `eve.json` and `fast.log`. The second copy (a generic "IDS event." alert) carries no attack label, even when the first does.
- **Sensitive data:**
  - The synthetic sets have none.
  - AIT contains simulated users' account names, internal IP addresses and mail metadata from a testbed. No real people are involved.

## Collection

- **Golden set:** written by hand from the [labelling guide](labelling.md), one example per hard case, each with a rationale.
- **Generated alerts:** [`synth.py`](../src/alert_triage/synth.py) has ten scenario families with fixed weights. Each draws values from synthetic pools and sets the label by the same rules as the labelling guide. `--noise` flips a fraction of labels (3% by default for training) to mimic analyst disagreement.
- **AIT:** a real Wazuh manager read the logs of each testbed. In each network, simulated staff mail, browse, share files and administer servers, and one multi-step attack runs:
  - network and service scans
  - WordPress scanning and directory brute force
  - a web shell
  - password cracking
  - privilege escalation
  - DNS exfiltration

## Preprocessing and labelling

- **Golden set:** labelled by one person, with no second labeller yet, so agreement is unmeasured. It is on the roadmap.
- **AIT labels:** derived from the authors' per-alert label files ([ait-aecid/alert-data-set](https://github.com/ait-aecid/alert-data-set), `alerts_csv/`). Each alert is joined on (time, rule description):
  - an attack step → `actionable`
  - outside every attack phase → `benign`
  - otherwise left out

  Every alert in the four evaluation networks joins to a label row.
- **Sampling:** AIT alerts repeat heavily; one network raised 14,000 identical "Dovecot Authentication Success" alerts. The builder keeps at most 20 alerts per (network, rule, description, label), chosen by a hash of their position, so the sample is reproducible. It records each kept alert's weight. The unsampled stream is kept separately for incident grouping.
- **Raw data:** not stored in the repo. [`scripts/build_ait_dataset.py`](../scripts/build_ait_dataset.py) downloads it from its sources and checks the MD5 sums, so every build uses the same bytes.

## Uses

- **Intended:** training and scoring alert-triage classifiers; measuring triage workload (attacks caught, noise closed, tickets).
- **Not suitable for:**
  - estimating how often real attacks happen (AIT has one scripted attack per network)
  - judging individuals
  - benchmarking detection rules: these are alerts Wazuh already raised
- **Risks:**
  - The golden set and the generator share an author and a labelling guide, so models trained on generated data score optimistically on the golden set.
  - The real-data results show this: generated-only training catches 0.50 of real attack volume.

## Distribution

- **Golden set and generator:** in this repository, MIT licence.
- **AIT-ADS:** [Zenodo, doi:10.5281/zenodo.8263181](https://doi.org/10.5281/zenodo.8263181), CC BY 4.0. Cite Landauer, Skopik, Wurzenberger, *Introducing a New Alert Data Set for Multi-Step Attack Analysis*, CSET 2024, [doi:10.1145/3675741.3675748](https://doi.org/10.1145/3675741.3675748).
- **AIT label files:** [ait-aecid/alert-data-set](https://github.com/ait-aecid/alert-data-set), GPL-3.0, pinned to commit `5459b57`.
- Derived AIT files are built locally and never committed or redistributed here.

## Maintenance

- Maintained by the repository owner. Errors can be reported as GitHub issues.
- The golden set changes only by pull request, and every CI run re-scores it.
- The AIT sources are pinned by URL and checksum. A change upstream makes the build fail rather than silently change the data.
