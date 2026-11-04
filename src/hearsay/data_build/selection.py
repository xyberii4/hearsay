"""filter attack alerts from candidates"""

import random
from collections import defaultdict
from itertools import zip_longest

from hearsay.data_build.detections import Detection

MAX_PER_TECHNIQUE = 20

SEED = 2026


def select_attacks(detections: list[Detection]) -> list[Detection]:
    """one alert per rule per recording, at most MAX_PER_TECHNIQUE per technique"""

    # rules firing again in the same recording is likely a copy
    firsts = {}
    for detection in detections:
        firsts.setdefault(
            (detection.technique, detection.log.parent, detection.rule), detection
        )

    by_technique = defaultdict(list)
    for detection in firsts.values():
        by_technique[detection.technique].append(detection)

    selected = []
    for technique, found in sorted(by_technique.items()):
        if len(found) > MAX_PER_TECHNIQUE:
            found = _spread(found, random.Random(f"{SEED}:{technique}"))

        selected.extend(found)

    return selected


def _spread(found: list[Detection], rng: random.Random) -> list[Detection]:
    by_recording = defaultdict(list)
    for detection in found:
        by_recording[detection.log.parent].append(detection)

    groups = list(by_recording.values())
    rng.shuffle(groups)

    for group in groups:
        rng.shuffle(group)

    turns = [d for turn in zip_longest(*groups) for d in turn if d is not None]

    return turns[:MAX_PER_TECHNIQUE]
