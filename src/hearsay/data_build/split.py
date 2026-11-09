"""
splits alerts into the dev and test sets

recordings are always kept whole, with 30/70 dev-test split
"""

import random
from collections import Counter, defaultdict
from pathlib import Path

from hearsay.data_build.detections import Detection

SEED = 2026


def dev_recordings(detections: list[Detection]) -> set[Path]:
    alerts_in = Counter(detection.log.parent for detection in detections)

    by_technique = defaultdict(set)
    for detection in detections:
        by_technique[detection.technique].add(detection.log.parent)

    dev = set()
    for technique, recordings in by_technique.items():
        target = round(sum(alerts_in[r] for r in recordings) / 3)
        order = sorted(recordings)
        random.Random(f"{SEED}:{technique}").shuffle(order)

        taken = 0
        for recording in order:
            if taken + alerts_in[recording] <= target:
                dev.add(recording)
                taken += alerts_in[recording]

    return dev
