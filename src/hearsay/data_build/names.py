"""where each recording's lab names go in the pretend company

the recordings come from test labs, so their computer, user and domain names
would give away an alert as an attack
each lab computer is mapped to a company computer that fits the attack
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from functools import cache
from typing import Any

from hearsay.data_build.detections import Detection


@dataclass(frozen=True)
class Machine:
    name: str  # computer in company/facts.json
    users: dict[str, str] = field(default_factory=dict)  # lab account -> username


COMPANY_DOMAIN = "fernbrook.internal"
COMPANY_NETBIOS = "FERNBROOK"  # the short domain name in DOMAIN\user

DOMAINS = {
    "theshire.local": COMPANY_DOMAIN,
    "mordor.local": COMPANY_DOMAIN,
    "attackrange.local": COMPANY_DOMAIN,
    "snapattack.labs": COMPANY_DOMAIN,
    "contoso.local": COMPANY_DOMAIN,
    "nas.domain": COMPANY_DOMAIN,
    "THESHIRE": COMPANY_NETBIOS,
    "MORDOR": COMPANY_NETBIOS,
    "ATTACKRANGE": COMPANY_NETBIOS,
    "NAS": COMPANY_NETBIOS,
}

# recording folder -> lab computer -> company computer
NAMES: dict[str, dict[str, Machine]] = {
    # otrf: every recording ran on one lab computer, WORKSTATION5
    "otrf/T1003.001/cmd_lsass_memory_dumpert_syscalls": {
        "WORKSTATION5": Machine("FIN-LAPTOP-01", {"wardog": "mokafor"}),
    },
    "otrf/T1003.001/empire_mimikatz_logonpasswords": {
        "WORKSTATION5.theshire.local": Machine("HR-LAPTOP-02", {"pgustavo": "nkaur"}),
    },
    "otrf/T1003.001/empire_mimikatz_lsadump_patch": {
        # wardog is the local admin account, rid 500, in the dumped password list
        "WORKSTATION5.theshire.local": Machine(
            "MGMT-LAPTOP-02", {"pgustavo": "pdas", "wardog": "Administrator"}
        ),
    },
    "otrf/T1003.001/psh_lsass_memory_dump_comsvcs": {
        "WORKSTATION5": Machine("IT-WS-03", {"wardog": "lchen"}),
    },
    "otrf/T1003.001/rdp_interactive_taskmanager_lsass_dump": {
        "WORKSTATION5.theshire.local": Machine(
            "SALES-LAPTOP-02", {"pgustavo": "cmendes"}
        ),
        # the lab's domain controller, seen in the events around the alerts
        "MORDORDC": Machine("SRV-DC-01"),
    },
    "otrf/T1053.005/empire_schtasks_creation_execution_elevated_user": {
        "WORKSTATION5.theshire.local": Machine(
            "FIN-LAPTOP-02", {"pgustavo": "ahughes"}
        ),
        "MORDORDC": Machine("SRV-DC-01"),
    },
    "otrf/T1053.005/empire_schtasks_creation_standard_user": {
        "WORKSTATION5.theshire.local": Machine(
            "SALES-LAPTOP-01", {"pgustavo": "tobrien"}
        ),
    },
    "otrf/T1053.005/schtask_create": {
        "WORKSTATION5.theshire.local": Machine("IT-WS-01", {"pgustavo": "dmorgan"}),
        # only named in the command line, as the task's remote target
        "WORKSTATION6": Machine("FIN-LAPTOP-03"),
    },
    "otrf/T1105/cmd_bitsadmin_download_psh_script": {
        "WORKSTATION5": Machine("HR-LAPTOP-01", {"wardog": "ewright"}),
    },
    "otrf/T1547.001/empire_persistence_registry_modification_run_keys_elevated_user": {
        "WORKSTATION5.mordor.local": Machine("MGMT-LAPTOP-01", {"pgustavo": "hcole"}),
    },
    "otrf/T1547.001/empire_persistence_registry_modification_run_keys_standard_user": {
        "WORKSTATION5.theshire.local": Machine(
            "SALES-LAPTOP-03", {"pgustavo": "gwatts"}
        ),
        "MORDORDC": Machine("SRV-DC-01"),
    },
    # splunk
    "splunk/T1003.001/atomic_red_team": {
        "win-dc-807.attackrange.local": Machine(
            "SRV-DC-01", {"Administrator": "dmorgan"}
        ),
        "win-host-mhaag-attack-range-622": Machine(
            "IT-WS-01", {"Administrator": "dmorgan"}
        ),
    },
    "splunk/T1003.001/snapattack": {
        "win10-base": Machine("FIN-LAPTOP-03"),
        "quadra.snapattack.labs": Machine("SRV-ACCT-01"),
    },
    "splunk/T1053.005/asyncrat_highest_priv_schtasks": {
        "win-dc-ctus-attack-range-460.attackrange.local": Machine(
            "FIN-LAPTOP-04", {"Administrator": "jtan"}
        ),
    },
    "splunk/T1053.005/atomic_red_team": {
        "mswin-server.attackrange.local": Machine("SRV-PRINT-01"),
        "win-dc-893.attackrange.local": Machine(
            "SRV-FILE-01", {"Administrator": "rpatel"}
        ),
    },
    "splunk/T1053.005/lateral_movement": {
        "win-dc-128.attackrange.local": Machine(
            "IT-WS-02", {"Administrator": "rpatel"}
        ),
    },
    "splunk/T1053.005/lateral_movement_lolbas": {
        "win-dc-128.attackrange.local": Machine(
            "IT-WS-01", {"Administrator": "dmorgan"}
        ),
    },
    # close: fact-auto-shutdown, a laptop and its owner
    "splunk/T1053.005/schtask_shutdown": {
        "win-dc-431.attackrange.local": Machine(
            "HR-LAPTOP-01", {"Administrator": "ewright"}
        ),
    },
    # the leaver's spare laptop, which should be switched off
    "splunk/T1053.005/schtask_system": {
        "win-dc-mhaag-attack-range-139.attackrange.local": Machine(
            "SALES-LAPTOP-04", {"Administrator": "jfoster", "seneo": "jfoster"}
        ),
    },
    "splunk/T1053.005/schtasks": {
        "win-dc-974.attackrange.local": Machine(
            "SALES-LAPTOP-02", {"Administrator": "cmendes"}
        ),
    },
    # close: fact-oncall-checklist
    "splunk/T1053.005/windows_taskschedule": {
        "win-dc-469.attackrange.local": Machine("SRV-DC-01"),
    },
    "splunk/T1059.001/atomic_red_team": {
        "win-dc-974.attackrange.local": Machine("IT-WS-03", {"Administrator": "lchen"}),
    },
    "splunk/T1059.001/encoded_powershell": {
        "ar-win-3": Machine("SALES-LAPTOP-03", {"Administrator": "gwatts"}),
        "win-dc-397.attackrange.local": Machine(
            "SRV-DEPLOY-01", {"Administrator": "rpatel"}
        ),
    },
    "splunk/T1059.001/hidden_powershell": {
        "win-dc-555.attackrange.local": Machine(
            "FIN-LAPTOP-02", {"Administrator": "ahughes"}
        ),
    },
    "splunk/T1059.001/malicious_cmd_line_samples": {
        "project-saopaulo-host": Machine("SRV-FILE-01"),
    },
    "splunk/T1059.001/msix_powershell": {
        "DESKTOP-DEF456.contoso.local": Machine("HR-LAPTOP-02", {"Admin": "nkaur"}),
        "DESKTOP-ABC123.contoso.local": Machine("MGMT-LAPTOP-01", {"User": "hcole"}),
    },
    # close: fact-ec2-launch and fact-aws-ssm-agent, a server and an IT admin
    "splunk/T1059.001/obfuscated_powershell": {
        "win-dc-397.attackrange.local": Machine(
            "SRV-ACCT-01", {"Administrator": "dmorgan"}
        ),
    },
    # close: fact-ansible-config, fact-ec2-launch and fact-aws-ssm-agent
    # ansible logged in as the lab Administrator, so it becomes svc_ansible
    "splunk/T1059.001/powershell_execution_policy": {
        "win-dc-235.attackrange.local": Machine(
            "SRV-FILE-01", {"Administrator": "svc_ansible"}
        ),
    },
    "splunk/T1059.001/powershell_github": {
        "EC2AMAZ-6MV6IEF": Machine("FIN-LAPTOP-01", {"Administrator": "mokafor"}),
    },
    # close: fact-ec2-launch on ar-win-2
    "splunk/T1059.001/powershell_remotesigned": {
        "ar-win-dc.attackrange.local": Machine(
            "SRV-DC-01", {"Administrator": "rpatel"}
        ),
        "ar-win-2.attackrange.local": Machine("SRV-DEPLOY-01"),
    },
    "splunk/T1059.001/powershell_script_block_logging": {
        "ar-win-2.attackrange.local": Machine("SRV-DEPLOY-01"),
    },
    "splunk/T1059.001/powershell_testing": {
        "win-dc-704.attackrange.local": Machine("IT-WS-03", {"Administrator": "lchen"}),
    },
    # close: fact-aws-ssm-agent; the tricky test runner was started by ansible
    "splunk/T1059.001/powershell_xml_requests": {
        "win-dc-549.attackrange.local": Machine(
            "SRV-PRINT-01", {"Administrator": "svc_ansible"}
        ),
    },
    "splunk/T1059.001/sharphound": {
        "win-dc-233.attackrange.local": Machine("SALES-LAPTOP-01"),
    },
    # close: fact-explorer-powershell on Dev-Win10-1, an IT workstation
    # the lab ran it as SYSTEM, the company's IT staff run it as themselves
    "splunk/T1059.001/snapattack": {
        "EC2AMAZ-NNKUICG": Machine("HR-LAPTOP-01"),
        "MSEDGEWIN10.snapattack.labs": Machine(
            "SALES-LAPTOP-03", {"snapattack": "gwatts"}
        ),
        "Dev-Win10-1": Machine("IT-WS-02", {"SYSTEM": "rpatel"}),
    },
    "splunk/T1059.001/threat_allow_switch": {
        "EC2AMAZ-UGL8NO0": Machine("FIN-LAPTOP-04", {"user": "jtan"}),
    },
    "splunk/T1059.001/trickbot_cmd_powershell": {
        "win-dc-299.attackrange.local": Machine(
            "FIN-LAPTOP-03", {"Administrator": "sbello"}
        ),
    },
    "splunk/T1059.001/unmanaged_powershell_execution": {
        "win-host-mvelazco-02713-447.attackrange.local": Machine(
            "SALES-LAPTOP-02", {"reed_larsen": "cmendes"}
        ),
    },
    "splunk/T1105/atomic_red_team": {
        "win-dc-792.attackrange.local": Machine(
            "SRV-DEPLOY-01", {"Administrator": "dmorgan"}
        ),
        "ar-win.nas.domain": Machine("IT-WS-02", {"Administrator": "rpatel"}),
        "win-dc-469.attackrange.local": Machine(
            "HR-LAPTOP-02", {"Administrator": "nkaur"}
        ),
    },
    "splunk/T1105/download_to_pipe_exec": {
        "ar-win-1": Machine("MGMT-LAPTOP-02", {"Administrator": "pdas"}),
    },
    "splunk/T1547.001/atomic_red_team": {
        "mswin-server.attackrange.local": Machine(
            "SRV-PRINT-01", {"Administrator": "dmorgan"}
        ),
        "win-dc-942.attackrange.local": Machine(
            "FIN-LAPTOP-01", {"Administrator": "mokafor"}
        ),
    },
    "splunk/T1547.001/snapattack": {
        "win10-base": Machine("HR-LAPTOP-01"),
    },
}

BUILT_IN_USERS = {"administrator", "admin", "system", "user"}

# windows cuts computer names to 15 characters in DOMAIN\user
NETBIOS_LENGTH = 15

_START = r"(?<![\w-])"
_END = r"(?![\w-])"


def rename(detection: Detection) -> Detection:
    """swap every lab computer, user and domain name for company version"""

    recording = str(detection.log.parent)

    if recording not in NAMES:
        raise ValueError(f"no company names for recording {recording}")

    machines = NAMES[recording]

    if detection.host not in machines:
        raise ValueError(
            f"lab computer {detection.host} in {recording} has no company name"
        )

    computers = {}
    for lab, machine in machines.items():
        short = lab.split(".")[0]
        computers[short] = computers[short[:NETBIOS_LENGTH]] = machine.name

    users = machines[detection.host].users
    built_in = _with_short_names(
        {
            lab: company
            for lab, company in users.items()
            if lab.lower() in BUILT_IN_USERS
        }
    )

    lab_only = _with_short_names(
        {
            lab: company
            for lab, company in users.items()
            if lab.lower() not in BUILT_IN_USERS
        }
    )

    # cached, as events repeat the same values many times
    @cache
    def rewrite(value: Any) -> Any:
        if not isinstance(value, str):
            return value

        value = _swap(value, DOMAINS)
        value = _swap_accounts(value, built_in, computers)
        value = _swap(value, lab_only)

        return _swap(value, computers)

    return replace(
        detection,
        host=machines[detection.host].name,
        events=[
            {k: rewrite(v) for k, v in event.items()} for event in detection.events
        ],
    )


def _with_short_names(users: dict[str, str]) -> dict[str, str]:
    """lowercase lab user -> company user, plus 8.3 short form for windows paths

    e.g. C:\\Users\\ADMINI~1 for Administrator
    """

    names = {}

    for lab, company in users.items():
        names[lab.lower()] = company

        if len(lab) > 8:
            names[f"{lab[:6]}~1".lower()] = (
                f"{company[:6]}~1".upper() if len(company) > 8 else company
            )

    return names


def _swap_accounts(text: str, users: dict[str, str], computers: dict[str, str]) -> str:
    """rename users only right after DOMAIN\\ or Users\\"""

    if not users:
        return text

    owners = ["NT AUTHORITY", "Users", COMPANY_NETBIOS, *computers]
    pattern = rf"{_START}({_any(owners)})\\({_any(users)}){_END}"

    def swap(match: re.Match[str]) -> str:
        owner = match[1]

        if owner.upper() == "NT AUTHORITY":
            owner = COMPANY_NETBIOS

        return f"{owner}\\{users[match[2].lower()]}"

    return re.sub(pattern, swap, text, flags=re.IGNORECASE)


def _swap(text: str, names: dict[str, str]) -> str:
    if not names:
        return text

    lower = {lab.lower(): company for lab, company in names.items()}
    pattern = rf"{_START}({_any(names)}){_END}"

    return re.sub(pattern, lambda m: lower[m[1].lower()], text, flags=re.IGNORECASE)


def _any(names: Iterable[str]) -> str:
    # longest first, so "nas.domain" wins over "NAS"
    return "|".join(re.escape(name) for name in sorted(names, key=len, reverse=True))
