"""where each recording's lab names go in the pretend company

the recordings come from test labs, so their computer, user and domain names
would give away an alert as an attack
each lab computer is mapped to a company computer that fits the attack
"""

from dataclasses import dataclass, field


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
        "WORKSTATION5.theshire.local": Machine("MGMT-LAPTOP-02", {"pgustavo": "pdas"}),
    },
    "otrf/T1003.001/psh_lsass_memory_dump_comsvcs": {
        "WORKSTATION5": Machine("IT-WS-03", {"wardog": "lchen"}),
    },
    "otrf/T1003.001/rdp_interactive_taskmanager_lsass_dump": {
        "WORKSTATION5.theshire.local": Machine(
            "SALES-LAPTOP-02", {"pgustavo": "cmendes"}
        ),
    },
    "otrf/T1053.005/empire_schtasks_creation_execution_elevated_user": {
        "WORKSTATION5.theshire.local": Machine(
            "FIN-LAPTOP-02", {"pgustavo": "ahughes"}
        ),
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
        "WORKSTATION5.mordor.local": Machine("MGMT-LAPTOP-01"),
    },
    "otrf/T1547.001/empire_persistence_registry_modification_run_keys_standard_user": {
        "WORKSTATION5.theshire.local": Machine("SALES-LAPTOP-03"),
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
