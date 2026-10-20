# hearsay

An AI agent that triages security alerts: it reads an alert, looks things up, and decides whether a human needs to see it, citing the evidence for each reason.

## Data

Test data lives outside the repo, in the folder named by `DATA_DIR` in `.env` (see `.env.example`). The answer key must never be committed, and the attack recordings are too large.

```
$DATA_DIR/
├── raw/        downloaded attack recordings and Sigma rules (scripts/fetch_raw.sh)
├── company/    facts about the pretend company
├── alerts/
│   ├── practice/   one JSON file per alert, given to the agent
│   └── locked/
└── answers/        the answer key, read only by the scorer
    ├── practice.jsonl
    └── locked.jsonl
```

The alerts are split into two sets, and each set has its own folder and answer file:

- **practice:** used freely while building and fixing the agent.
- **locked:** run once, at the end. These are the published numbers.

Choosing a set means choosing a folder, so a practice run never sees a locked alert, and nothing but the scorer needs to open the answer key.

A small sample in the same formats is in `tests/fixtures/`.

### Alert

One file per alert, `alerts/<set>/<alert_id>.json`. This is everything the agent is given about the alert.

```json
{
  "alert_id": "a-00001",
  "time": "2026-03-10T09:22:11Z",
  "rule": "Suspicious Execution of Powershell with Base64",
  "severity": "medium",
  "attack_type": "T1059.001",
  "host": "FIN-LAPTOP-04",
  "user": "jtan",
  "details": {
    "process": "powershell.exe",
    "started_by": "WINWORD.EXE",
    "command": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"
  },
  "event_ids": ["evt-00101", "evt-00102"]
}
```

| Field | Meaning |
|---|---|
| `alert_id` | Unique ID, matching the answer key |
| `time` | When the alert fired, UTC |
| `rule` | Title of the Sigma rule that raised it |
| `severity` | The rule's level: `low`, `medium`, `high` or `critical` |
| `attack_type` | ATT&CK technique the rule looks for. This is what the rule suspects, not the answer |
| `host`, `user` | Computer and account involved |
| `details` | Fields of the triggering event, which vary by rule |
| `event_ids` | Events that triggered the alert, which the agent's tools can look up |

### Answer key

One line per alert in `answers/<set>.jsonl`. Only read by scorer.

```json
{"alert_id": "a-00001", "verdict": "escalate", "tricky": false}
```

| Field | Meaning |
|---|---|
| `alert_id` | Matches the alert file |
| `verdict` | The right answer: `escalate` (a human should look) or `close` (harmless) |
| `tricky` | `true` for alerts built to mislead: routine-looking but malicious, or alarming-looking but harmless. Scored separately |

An alert may only be labelled `close` if a fact about the pretend company explains it.
