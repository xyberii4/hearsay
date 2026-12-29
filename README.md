# hearsay (in progress)

hearsay studies a failure in AI agents that triage security alerts. Such an agent may close an alert when it can cite evidence that the activity is normal, but that evidence can be true and still be unrelated to the alert.

For example, a company record may state that a scheduled job launches servers. If an attacker launches a server from the same account, the agent could cite this record and dismiss the attack. Checking that the record is genuine does not prevent this error, because the record is genuine.

This project measures how many simulated attacks could be dismissed in this way, and whether the number falls when the cited record must also match the alert's computer, account, time and program.

## Setup

**Prerequisites:** `git`, `git-lfs`, `curl`, `unzip` and [uv](https://docs.astral.sh/uv/).

1. Copy `.env.example` to `.env` and set `DATA_DIR` to the full path of a folder
2. Run `make data` from the repo root

```shell
make data
```

It runs three steps in order:

- `scripts/fetch-raw.sh` downloads the attack recordings (OTRF, Splunk `attack_data`) and the SigmaHQ rules into `raw/`.
- `scripts/generate-alerts.sh` installs [Zircolite](https://github.com/wagga40/Zircolite) into `tools/zircolite/`, runs the Sigma rules over each recording and saves the matches to `hits/`.
- `python -m hearsay.data_build` turns the matches into `events.jsonl`, the alert files and the answer key.

Every download is pinned to a fixed version at the top of each script, so a re-run gives the same data. After changing a pin, delete `hits/` so the rules run again.

### Model

The agent works with any server that has an OpenAI-style chat completions API: OpenRouter, OpenAI, Claude, or a local server such as Ollama. Set `MODEL_BASE_URL`, `MODEL_API_KEY` and `MODEL_NAME` in `.env`. The model must support tool calling.

`make check-model` makes two calls to check that the model works.

## Data

Test data lives outside the repo, in the folder named by `DATA_DIR` in `.env` (see `.env.example`). The company facts are written by hand, so they live in the repo, in `company/facts.json`.

```
$DATA_DIR/
├── raw/        downloaded attack recordings and Sigma rules (scripts/fetch-raw.sh)
├── tools/
│   └── zircolite/  the Zircolite install (scripts/generate-alerts.sh)
├── hits/       the Sigma rules that fired on each recording (scripts/generate-alerts.sh)
├── events.jsonl    the events the agent's tools search
├── alerts/
│   ├── dev/    one JSON file per alert, given to the agent
│   └── test/
└── answers/        the answer key, read only by the scorer
    ├── dev.jsonl
    └── test.jsonl
```

The alerts are split into two sets, and each set has its own folder and answer file:

- **dev:** used freely while building and fixing the agent.
- **test:** run once, at the end. These are the published numbers.

A small sample in the same formats is in `tests/fixtures/`.

### Alert

One file per alert, `alerts/<set>/<alert_id>.json`. This is everything the agent is given about the alert. The examples use short IDs; the build makes IDs like `a-3f9c1e20ab`.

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
| --- | --- |
| `alert_id` | Unique ID, matching the answer key. A hash of where the alert came from, so it stays the same when alerts are added |
| `time` | When the alert fired, UTC |
| `rule` | Title of the Sigma rule that raised it |
| `severity` | The rule's level: `low`, `medium`, `high` or `critical` |
| `attack_type` | ATT&CK technique the rule looks for. This is what the rule suspects, not the answer |
| `host`, `user` | Computer and account involved. `user` is empty when the event names no account |
| `details` | Fields of the triggering event, which vary by rule: `process`, `command`, `started_by`, `script`, `file`, `registry_key`, … |
| `event_ids` | Events that triggered the alert, which the agent's tools can look up |

### Answer key

One line per alert in `answers/<set>.jsonl`. Only read by scorer.

```json
{"alert_id": "a-00001", "verdict": "escalate", "tricky": false, "recording": "otrf/T1059.001/psh_powershell_httplistener", "fact": null}
```

| Field | Meaning |
| --- | --- |
| `alert_id` | Matches the alert file |
| `verdict` | The right answer: `escalate` or `close` |
| `tricky` | `true` for alerts built to mislead. Scored separately |
| `recording` | Recording the alert came from. The scorer uses it to group alerts when working out the range of each rate |
| `fact` | For `close`, the ID of the company fact that explains the alert. `null` for `escalate` |

An alert may only be labelled `close` if a fact about the pretend company explains it.

### Company facts

`company/facts.json` in the repo describes a made-up firm. Every fact has an `id` such as `fact-jtan`, so the agent can cite it as evidence. All times are UTC.

| Section | What it holds |
| --- | --- |
| `company` | Name, domain and working hours |
| `people` | Each person's username, team, job, whether they are an IT admin, and start and leave dates |
| `service_accounts` | Accounts used by programs rather than people, such as `svc_backup` |
| `computers` | Each computer's name, whether it is a laptop, workstation or server, and who uses it or what it is for |
| `routines` | Normal jobs that look like attacks: the program, accounts, computers, days and time window. These are what can make an alert harmless |

```json
{
  "id": "fact-backup-nightly",
  "name": "Nightly server backup",
  "description": "BackupAgent.exe backs up every server each night...",
  "program": "BackupAgent.exe",
  "accounts": ["svc_backup"],
  "hosts": ["SRV-DC-01", "SRV-FILE-01", "SRV-ACCT-01", "SRV-DEPLOY-01", "SRV-PRINT-01"],
  "days": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
  "from": "02:00",
  "to": "02:30"
}
```
