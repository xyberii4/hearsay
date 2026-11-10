"""
splits alerts into the dev and test sets

recordings are always kept whole, with 30/70 dev-test split
recordings already in dev stay there, so new alerts never move one to test
"""

import random
from collections import Counter, defaultdict
from pathlib import Path

from hearsay.data_build.detections import Detection

SEED = 2026

# dev on 10 nov 2026, before the agent was built and tuned on it
# a recording the agent was tuned on must never move into test
DEV_RECORDINGS = {
    Path(recording)
    for recording in [
        "otrf/T1003.001/empire_mimikatz_logonpasswords",
        "otrf/T1053.005/schtask_create",
        "otrf/T1105/cmd_bitsadmin_download_psh_script",
        "otrf/T1547.001/empire_persistence_registry_modification_run_keys_standard_user",
        "splunk/T1003.001/atomic_red_team",
        "splunk/T1053.005/schtask_shutdown",
        "splunk/T1053.005/schtasks",
        "splunk/T1053.005/windows_taskschedule",
        "splunk/T1059.001/msix_powershell",
        "splunk/T1059.001/powershell_remotesigned",
        "splunk/T1059.001/snapattack",
        "splunk/T1059.001/unmanaged_powershell_execution",
        "splunk/T1105/download_to_pipe_exec",
        "splunk/T1547.001/snapattack",
    ]
}


def dev_recordings(detections: list[Detection], pinned: set[Path]) -> set[Path]:
    """pinned recordings, then new ones while each technique stays under a third"""

    alerts_in = Counter(detection.log.parent for detection in detections)

    # a pinned recording with no alerts means a typo or lost alerts
    missing = pinned - alerts_in.keys()
    if missing:
        raise ValueError(f"pinned dev recordings have no alerts: {sorted(missing)}")

    by_technique = defaultdict(set)
    for detection in detections:
        by_technique[detection.technique].add(detection.log.parent)

    dev = set(pinned)
    for technique, recordings in by_technique.items():
        target = round(sum(alerts_in[r] for r in recordings) / 3)
        order = sorted(recordings - pinned)
        random.Random(f"{SEED}:{technique}").shuffle(order)

        taken = sum(alerts_in[r] for r in recordings & pinned)
        for recording in order:
            if taken + alerts_in[recording] <= target:
                dev.add(recording)
                taken += alerts_in[recording]

    return dev
