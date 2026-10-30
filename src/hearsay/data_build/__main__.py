"""
lists the candidate attack alerts
uv run python -m hearsay.data_build <hits folder>
"""

import sys
from pathlib import Path

from hearsay.data_build.detections import load_detections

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

    for detection in detections:
        event = detection.events[0]
        what = next((str(event[f]) for f in SUMMARY_FIELDS if f in event), "")
        print(
            f"{detection.technique}  {detection.log.parent}  {detection.rule}  "
            f"{detection.host}  {len(detection.events)} events  {what[:100]}"
        )

    print()
    for technique in sorted({detection.technique for detection in detections}):
        found = [d for d in detections if d.technique == technique]
        recordings = {d.log.parent for d in found}
        print(f"{technique}: {len(found)} alerts from {len(recordings)} recordings")


if __name__ == "__main__":
    main()
