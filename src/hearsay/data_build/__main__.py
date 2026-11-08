"""
lists the picked attack alerts, and how many are harmless by hand label
every alert is renamed and scrubbed, then moved into company timeline
uv run python -m hearsay.data_build <hits folder>
"""

import sys
from pathlib import Path

from hearsay.data_build.detections import load_detections
from hearsay.data_build.hand_labels import HAND_LABELS, apply_hand_labels
from hearsay.data_build.names import rename
from hearsay.data_build.scrub import check_clues, scrub
from hearsay.data_build.selection import select_attacks
from hearsay.data_build.timeline import company_days, load_routines, move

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
    detections = load_detections(Path(sys.argv[1]))
    attacks, tricky, harmless = apply_hand_labels(detections, HAND_LABELS)

    selected = [scrub(rename(d)) for d in select_attacks(attacks) + tricky]
    harmless = [(scrub(rename(d)), label) for d, label in harmless]

    check_clues(selected + [d for d, _ in harmless])

    routines = load_routines(FACTS)
    shifts = company_days(
        [(d, None) for d in selected]
        + [(d, routines.get(label.fact)) for d, label in harmless]
    )

    selected = [move(d, shifts) for d in selected]
    harmless = [(move(d, shifts), label) for d, label in harmless]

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


if __name__ == "__main__":
    main()
