"""
lists the picked attack alerts, and how many are harmless by hand label
every alert is renamed, scrubbed, moved into company timeline, then split
into dev and test sets

the events around the alerts are saved for agent's tools to search
the alert files and answer key are written for each set

uv run python -m hearsay.data_build <hits folder> <output folder>
"""

import sys
from pathlib import Path

from hearsay.data_build.detections import load_detections
from hearsay.data_build.events import save_events, surroundings
from hearsay.data_build.hand_labels import (
    HAND_LABELS,
    Close,
    apply_hand_labels,
    check_no_attack_near,
)
from hearsay.data_build.names import rename
from hearsay.data_build.scrub import check_clues, drop_lab_agent, scrub
from hearsay.data_build.selection import select_attacks
from hearsay.data_build.split import DEV_RECORDINGS, dev_recordings
from hearsay.data_build.timeline import company_days, load_routines, move
from hearsay.data_build.write import write_sets

FACTS = Path(__file__).parents[3] / "company" / "facts.json"

SUMMARY_FIELDS = [
    "CommandLine",
    "ScriptBlockText",
    "TargetObject",
    "TargetFilename",
    "SourceImage",
    "Image",
]


def main():
    hits, output = Path(sys.argv[1]), Path(sys.argv[2])

    detections = load_detections(hits)
    attacks, tricky, harmless = apply_hand_labels(detections, HAND_LABELS)

    picked = [d for d in select_attacks(attacks) if drop_lab_agent(d).events]

    alerts = [(d, None) for d in picked] + tricky
    check_no_attack_near(harmless, [d for d, _ in alerts])
    alerts += harmless

    # widened before renaming, as the events files hold the lab names and times
    windows = surroundings([d for d, _ in alerts], hits)

    alerts = [(scrub(rename(d)), label) for d, label in alerts]
    windows = [scrub(rename(drop_lab_agent(d))) for d in windows]

    check_clues([d for d, _ in alerts] + windows)

    routines = load_routines(FACTS)
    shifts = company_days(
        [
            (d, routines.get(label.fact) if isinstance(label, Close) else None)
            for d, label in alerts
        ]
    )

    alerts = [(move(d, shifts), label) for d, label in alerts]
    windows = [move(d, shifts) for d in windows]

    save_events(windows, output / "events.jsonl")

    dev = dev_recordings([d for d, _ in alerts], DEV_RECORDINGS)
    write_sets(alerts, dev, output)

    selected = [d for d, label in alerts if not isinstance(label, Close)]
    harmless = [d for d, label in alerts if isinstance(label, Close)]

    for detection in selected:
        event = detection.events[0]
        what = next((str(event[f]) for f in SUMMARY_FIELDS if f in event), "")

        print(
            f"{detection.technique}  {detection.log.parent}  {detection.rule}  "
            f"{detection.host}  {len(detection.events)} events  {what[:100]}"
        )

    print()

    for technique in sorted({detection.technique for detection in detections}):
        candidates = [d for d in detections if d.technique == technique]
        picked = [d for d in selected if d.technique == technique]
        recordings = {d.log.parent for d in picked}

        print(
            f"{technique}: picked {len(picked)} of {len(candidates)} candidates, "
            f"from {len(recordings)} recordings"
        )

    print(f"total: {len(selected)}, of which tricky: {len(tricky)}")
    print(f"harmless by hand label: {len(harmless)}")

    for name, in_set in [("dev", True), ("test", False)]:
        attacks_in = [d for d in selected if (d.log.parent in dev) == in_set]
        harmless_in = [d for d in harmless if (d.log.parent in dev) == in_set]

        print(f"{name}: {len(attacks_in)} attacks, {len(harmless_in)} harmless")


if __name__ == "__main__":
    main()
