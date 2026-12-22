# Incidents: one ticket per activity, not per alert

Per-alert triage on real data has two problems ([real-data.md](real-data.md)):

- **Volume.** Even a perfect classifier sends every attack alert to an analyst. In the AIT evaluation networks that is 51,593 alerts for four attacks: one WordPress scan alone raises 7,700 alerts in a minute.
- **Blindness.** A DNS exfiltration raised 25,707 alerts that each look exactly like staff traffic. The evidence is that they all come from one place, which no single alert shows.

`alert-triage incidents` groups alerts into incidents and counts what reaches an analyst as **tickets**, one per escalated incident.

## How alerts are grouped

The rules are kept simple so that an analyst can predict the result ([`incidents.py`](../src/alert_triage/incidents.py)):

1. **Key.** Alerts with a source IP are keyed on it, whichever host or sensor saw them, so one scanner hitting five servers is one incident. Alerts without a source IP are keyed on the host and the user. Hosts are told apart by agent ID as well as name, because agent names need not be unique; in AIT every agent is called `wazuh-client`.
2. **Gap.** An incident stays open while its alerts keep coming. Thirty minutes of quiet (`--gap`) closes it.
3. **Span.** A quiet incident, with nothing escalated yet, is also closed after an hour (`--max-span`), so a host's all-day background noise can't swallow a later attack. An escalated incident stays open: once an analyst has a ticket, more of the same goes into it.
4. **Verdict.** An incident takes its most severe alert's verdict. It becomes a ticket if any of its alerts would have reached an analyst.

Grouping adds no model and no thresholds to tune: it only changes what an analyst is handed.

## How it is scored

Grouping needs every alert as it arrived, not a sample, so `make real-data` also writes `data/real/ait-eval-stream.jsonl.gz`. That file holds all 320,489 labelled alerts from the four evaluation networks.

- An **attack incident** contains at least one alert labelled actionable. It is **caught** if it becomes a ticket.
- A **noise incident** contains only benign alerts. It is **closed** if it doesn't become a ticket.
- **Attack alerts inside a ticket** is the share of actionable alerts that an analyst would see in some ticket.

```bash
make incidents
```

## Results

All 320,489 real alerts from the four evaluation networks, the same models as in [real-data.md](real-data.md):

| Trained on | Classifier | Alerts to analyst | Tickets | Attack incidents caught | Noise incidents closed |
|---|---|---|---|---|---|
| nothing | baseline | 120,513 | 7,779 | 11 of 25 | 14% |
| generated alerts | ml | 120,702 | 7,697 | 20 of 25 | 17% |
| real networks + generated | **ml** | **51,609** | **31** | **24 of 25** | **99.9%** |

With the best model, **51,609 alerts become 31 tickets**. 24 of the tickets are the four attacks, and 7 are false: busy hosts whose noise the model escalated. All but 4 of the 51,593 attack alerts are inside a ticket. The largest tickets are:

| Ticket | Alerts | Over | What it is |
|---|---|---|---|
| `10.229.0.4` | 32,778 | 55 hours | DNS exfiltration, seen from one end |
| `192.168.104.218` | 25,752 | 55 hours | the same exfiltration, seen from the other end |
| `172.21.128.119` | 7,746 | 1 minute | WordPress scan and directory brute force |
| `172.19.131.174` | 7,656 | 1 minute | the same attack in another network |

The DNS exfiltration, which no single alert reveals, is two tickets.

The one attack incident missed is four "HTTP unable to match response to request" alerts during password cracking. Nothing in those alerts says attack.

## Live

The API, `watch` and `classify` use the same rules as alerts arrive (`IncidentTracker`). `alert-triage incidents` runs the whole stream through that same tracker, so the live and the scored grouping can't drift apart. Each verdict says what it did to its incident: `new-ticket`, `raised`, `in-ticket` or `quiet`. In Wazuh, the first escalated alert of an incident is raised at full level and names the ticket. The rest of that ticket's alerts drop to level 5 (actionable) or 4 (needs context), so one attack is one loud alert. The lab's smoke test checks this with the web shell, whose three requests must become one ticket.

The tracker keeps only open incidents and forgets a key once it has been quiet for longer than the gap. State lives in memory, so a restart starts fresh, and several API workers would each group only their own alerts.

## What grouping doesn't do

- **It doesn't make a weak classifier good.** The baseline and the generated-only model escalate most noise, so grouping turns 120,000 alerts into 7,700 tickets, which is still unusable. Grouping multiplies a good classifier's value; it can't replace one.
- **A volume check doesn't find this exfiltration.** I tried flagging any incident at least ten times louder than its key's usual rate. The exfiltration runs at a steady 230 alerts an hour from the first hour of the data, so there is no quieter "usual" to compare it with. The check flagged 3 of the 112 hourly exfiltration windows and 27 noise incidents, so it was dropped. A real estate with weeks of history per host might do better.
- **The ground truth isn't a ticket count.** An attack incident here is a grouping of labelled alerts, so it depends on the grouping rules. "24 of 25" describes this grouping; another grouping would split the same attacks differently.

## Findings from the data

- **Suricata alerts come twice.** Every Suricata event reaches Wazuh from `eve.json` and from `fast.log`. The second copy is a generic "IDS event." alert, and the label files mark only the first as attack. That is most of the "benign" alerts inside the exfiltration tickets: they are the same queries.
- **`su` alerts come twice too.** The same `su` event decodes with user `gmorgan` and `data:gmorgan`, so it lands in two incidents. Both are caught, but a real deployment would normalise the user first.
- **Agent names repeat.** All AIT agents are called `wazuh-client`. Grouping by name alone would have merged every host in a network.
