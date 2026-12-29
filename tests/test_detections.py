import json
from datetime import UTC, datetime
from pathlib import Path

from hearsay.data_build.detections import load_detections


def _event(row_id: int, host: str, minute: int) -> dict:
    return {
        "row_id": row_id,
        "Computer": host,
        "SystemTime": f"2022-01-12T16:{minute:02d}:39.746187400Z",
    }


def _rule(title: str, level: str, tag: str, events: list[dict]) -> dict:
    return {"title": title, "rule_level": level, "tags": [tag], "matches": events}


def _write_hits(path: Path, rules: list[dict]) -> None:
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(rules))


def _bursts(hits: Path) -> set[tuple[str, str, tuple[int, ...]]]:
    return {
        (d.rule, d.host, tuple(e["row_id"] for e in d.events))
        for d in load_detections(hits)
    }


def test_groups_hits_into_bursts(tmp_path):
    log = tmp_path / "splunk" / "T1003.001" / "atomic_red_team" / "windows-sysmon.json"
    _write_hits(
        log,
        [
            _rule(
                "Medium",
                "medium",
                "attack.t1003.001",
                [_event(1, "DC", 0), _event(5, "DC", 30)],
            ),
            _rule(
                "High",
                "high",
                "attack.t1003.001",
                [
                    _event(1, "DC", 0),
                    _event(2, "DC", 3),
                    _event(3, "DC", 20),
                    _event(4, "WS", 1),
                ],
            ),
            _rule("Other", "critical", "attack.t1059.001", [_event(6, "DC", 2)]),
        ],
    )

    assert _bursts(tmp_path) == {
        ("High", "DC", (1, 2)),
        ("High", "DC", (3,)),
        ("High", "WS", (4,)),
        ("Medium", "DC", (5,)),
    }


def test_reads_otrf_host_and_converts_local_time(tmp_path):
    _write_hits(
        tmp_path / "otrf" / "T1053.005" / "schtask_create" / "hits.json",
        [
            _rule(
                "Rule",
                "high",
                "attack.t1053.005",
                [
                    {"row_id": 1, "Hostname": "WS", "EventTime": "2020-09-21 19:00:00"},
                    {"row_id": 2, "Hostname": "WS", "EventTime": "2020-09-21 19:10:00"},
                ],
            )
        ],
    )

    assert _bursts(tmp_path) == {("Rule", "WS", (1,)), ("Rule", "WS", (2,))}

    # schtask_create was recorded 5 hours behind utc
    first, _ = load_detections(tmp_path)
    assert first.start == datetime(2020, 9, 22, 0, 0, tzinfo=UTC)


def test_reads_snapattack_utc_suffix(tmp_path):
    _write_hits(
        tmp_path / "splunk" / "T1003.001" / "snapattack" / "snapattack.json",
        [
            _rule(
                "Rule",
                "high",
                "attack.t1003.001",
                [
                    {
                        "row_id": 1,
                        "Computer": "WS",
                        "SystemTime": "2022-07-01 14:58:56.218727 UTC",
                    }
                ],
            )
        ],
    )

    (detection,) = load_detections(tmp_path)
    assert detection.start == datetime(2022, 7, 1, 14, 58, 56, 218727, tzinfo=UTC)
