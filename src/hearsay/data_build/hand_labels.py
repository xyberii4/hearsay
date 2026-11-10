"""override with manual labels

every alert from an attack recording is labelled escalate by default but some are not the attack
"""

from dataclasses import dataclass

from hearsay.data_build.detections import Detection


@dataclass(frozen=True)
class Drop:
    reason: str


# escalate as nothing explains it
@dataclass(frozen=True)
class Tricky:
    reason: str


# harmless, as a company fact explains it
@dataclass(frozen=True)
class Close:
    fact: str  # id in company/facts.json
    reason: str


HAND_LABELS: dict[tuple[str, str, str], Drop | Tricky | Close] = {
    (
        "splunk/T1053.005/schtask_shutdown/windows-sysmon.json",
        "Suspicious Schtasks Schedule Types",
        "2020-12-08T08:47:40.451243+00:00",
    ): Close("fact-auto-shutdown", "the shutdown task from IT's power-saving guide"),
    (
        "splunk/T1053.005/windows_taskschedule/windows-taskschedule_xml.json",
        "Scheduled Task Executed Uncommon LOLBIN",
        "2021-11-09T21:41:57.045660+00:00",
    ): Close("fact-oncall-checklist", "the Run Notepad task opening the checklist"),
    (
        "splunk/T1059.001/powershell_remotesigned/windows-powershell-xml.json",
        "Potential PowerShell Obfuscation Using Alias Cmdlets",
        "2023-06-16T12:10:30.734400+00:00",
    ): Close("fact-ec2-launch", "amazon's Send-AdminCredentials.ps1 start-up script"),
    (
        "splunk/T1059.001/snapattack/snapattack.json",
        "Suspicious Encoded PowerShell Command Line",
        "2024-06-26T16:44:20.912387+00:00",
    ): Close(
        "fact-explorer-powershell", "decodes to Set-Location 'C:\\', started by DllHost"
    ),
    (
        "splunk/T1059.001/powershell_xml_requests/windows-sysmon.json",
        "Non Interactive PowerShell Process Spawned",
        "2020-11-20T10:33:13.599868+00:00",
    ): Close("fact-aws-ssm-agent", "amazon-ssm-agent reading the windows version"),
    (
        "splunk/T1059.001/powershell_execution_policy/windows-sysmon.json",
        "Suspicious Execution of Powershell with Base64",
        "2020-12-09T08:46:06.894936+00:00",
    ): Close("fact-ansible-config", "decodes to ansible's wrapper and reboot"),
    (
        "splunk/T1059.001/powershell_execution_policy/windows-sysmon.json",
        "Malicious PowerShell Commandlets - ProcessCreation",
        "2020-12-09T08:48:43.891366+00:00",
    ): Close("fact-ec2-launch", "Ec2Launch Set-Wallpaper from the Startup folder"),
    (
        "splunk/T1059.001/obfuscated_powershell/windows-sysmon.json",
        "Non Interactive PowerShell Process Spawned",
        "2021-01-19T10:25:41.500365+00:00",
    ): Close("fact-aws-ssm-agent", "ssm-agent-worker reading the windows version"),
    (
        "splunk/T1059.001/powershell_remotesigned/windows-powershell-xml.json",
        "Usage Of Web Request Commands And Cmdlets - ScriptBlock",
        "2023-06-16T12:10:30.521771+00:00",
    ): Close("fact-ec2-launch", "amazon's Install-EgpuManager.ps1 start-up script"),
    (
        "splunk/T1059.001/powershell_execution_policy/windows-sysmon.json",
        "Non Interactive PowerShell Process Spawned",
        "2020-12-09T08:47:07.772013+00:00",
    ): Close("fact-aws-ssm-agent", "amazon-ssm-agent reading the windows version"),
    (
        "splunk/T1059.001/powershell_remotesigned/windows-powershell-xml.json",
        "Malicious PowerShell Scripts - PoshModule",
        "2023-06-16T12:10:33.632519+00:00",
    ): Close("fact-ec2-launch", "Ec2Launch module loading windows forms"),
    (
        "splunk/T1059.001/powershell_xml_requests/windows-sysmon.json",
        "PowerShell Base64 Encoded Invoke Keyword",
        "2020-11-20T10:34:06.617079+00:00",
    ): Tricky("downloads and runs a script from the internet, nothing explains it"),
    (
        "splunk/T1059.001/obfuscated_powershell/windows-sysmon.json",
        "Non Interactive PowerShell Process Spawned",
        "2021-01-19T12:29:13.981320+00:00",
    ): Tricky('obfuscated Write-Host "Hello, World!", nothing explains it'),
    (
        "splunk/T1059.001/powershell_execution_policy/windows-sysmon.json",
        "Suspicious Encoded PowerShell Command Line",
        "2020-12-09T08:46:14.527472+00:00",
    ): Close("fact-ansible-config", "decodes to the ansible reboot"),
    (
        "splunk/T1059.001/obfuscated_powershell/windows-sysmon.json",
        "Malicious PowerShell Commandlets - ProcessCreation",
        "2021-01-19T12:13:45.482161+00:00",
    ): Close("fact-ec2-launch", "Ec2Launch Set-Wallpaper from the Startup folder"),
    (
        "splunk/T1059.001/atomic_red_team/windows-sysmon.json",
        "New PowerShell Instance Created",
        "2021-03-01T22:52:57.285363+00:00",
    ): Drop("informational rule, a real soc logs it but raises no alert"),
    (
        "splunk/T1059.001/sharphound/windows-sysmon.json",
        "New PowerShell Instance Created",
        "2021-06-03T13:51:58.407884+00:00",
    ): Drop("informational rule, a real soc logs it but raises no alert"),
    (
        "splunk/T1059.001/encoded_powershell/windows-sysmon.json",
        "Suspicious PowerShell Parameter Substring",
        "2021-01-19T13:27:04.923423+00:00",
    ): Tricky('-Exec bypass -enc of Write-Host "Hello World", nothing explains it'),
}


def apply_hand_labels(
    detections: list[Detection],
    labels: dict[tuple[str, str, str], Drop | Tricky | Close],
) -> tuple[
    list[Detection], list[tuple[Detection, Tricky]], list[tuple[Detection, Close]]
]:
    """split alerts into attacks, tricky and close

    attacks: no hand label, proceed to random draw
    tricky: picked by hand
    harmless: explained by company fact
    """

    keys = {_key(detection) for detection in detections}
    missing = [key for key in labels if key not in keys]

    if missing:
        raise ValueError(f"hand-labelled alerts not found in the hits: {missing}")

    attacks = []
    tricky = []
    harmless = []

    for detection in detections:
        label = labels.get(_key(detection))

        if label is None:
            attacks.append(detection)
        elif isinstance(label, Tricky):
            tricky.append((detection, label))
        elif isinstance(label, Close):
            harmless.append((detection, label))

    return attacks, tricky, harmless


def _key(detection: Detection) -> tuple[str, str, str]:
    return (str(detection.log), detection.rule, detection.start.isoformat())
