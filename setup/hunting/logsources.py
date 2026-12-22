"""How each Sigma log source maps to a data stream and to field names.

This is the contract between the converted rules and the Logstash pipeline:

* Windows events keep their original field names under ``winlog.event_data``.
* Generic categories (process, file, network, web, proxy, DNS, firewall) use ECS.
* Every other vendor log keeps its native JSON field names under a namespace
  named after the Sigma product, e.g. ``aws.eventName`` or ``okta.eventType``.
"""

import json
import os
import pathlib

SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = [
    "Microsoft-Windows-PowerShell/Operational",
    "PowerShellCore/Operational",
]

# Shared with the Logstash scripts, so rules and events always use the same names.
_FIELDS = json.loads(
    pathlib.Path(os.environ.get("FIELDS_FILE", "/app/mapping/fields.json")).read_text()
)
STREAMS = _FIELDS["streams"]
# Small products share a data stream. Field prefixes keep the product name.
STREAM_GROUPS = _FIELDS["stream_groups"]
HOST_FIELDS = _FIELDS["host_fields"]
CATEGORY_FIELDS = _FIELDS["category_fields"]

WINDOWS_FIELDS = {
    "EventID": "event.code",
    "Channel": "winlog.channel",
    "Provider_Name": "winlog.provider_name",
    "Computer": "winlog.computer_name",
    "ComputerName": "winlog.computer_name",
}

# Conditions that select the events a Windows category refers to.
_SYSMON_IDS = {
    "file_change": 2,
    "network_connection": 3,
    "sysmon_status": [4, 16],
    "process_termination": 5,
    "driver_load": 6,
    "image_load": 7,
    "create_remote_thread": 8,
    "raw_access_thread": 9,
    "process_access": 10,
    "file_event": 11,
    "registry_set": 13,
    "registry_event": [12, 13, 14],
    "create_stream_hash": 15,
    "pipe_created": [17, 18],
    "wmi_event": [19, 20, 21],
    "dns_query": 22,
    "file_delete": [23, 26],
    "process_tampering": 25,
    "file_executable_detected": 29,
    "sysmon_error": 255,
}
_KERNEL_FILE = {"Provider_Name": "Microsoft-Windows-Kernel-File"}

WINDOWS_CATEGORIES = {
    **{k: {"EventID": v, "Channel": SYSMON} for k, v in _SYSMON_IDS.items()},
    # Sysmon and native Security auditing both feed process rules. Logstash
    # copies the 4688 fields to their Sysmon names.
    "process_creation": {"EventID": [1, 4688], "Channel": [SYSMON, "Security"]},
    "registry_add": {"EventID": 12, "Channel": SYSMON, "EventType": "CreateKey"},
    "registry_delete": {
        "EventID": 12, "Channel": SYSMON,
        "EventType": ["DeleteKey", "DeleteValue"],
    },
    "ps_script": {"EventID": 4104, "Channel": POWERSHELL},
    "ps_module": {"EventID": 4103, "Channel": POWERSHELL},
    "ps_classic_start": {"EventID": 400, "Channel": "Windows PowerShell"},
    "ps_classic_provider_start": {"EventID": 600, "Channel": "Windows PowerShell"},
    # Sysmon has no equivalent; these need the Kernel-File ETW provider.
    "file_access": _KERNEL_FILE,
    "file_rename": _KERNEL_FILE,
}

HOST_CATEGORIES = {
    "process_creation": "process",
    "file_event": "file",
    "network_connection": "network",
}


def source_name(product, category, service):
    """Namespace for native fields, and default data stream name."""
    return product or category or service or "other"


def stream_name(product, category, service):
    name = source_name(product, category, service)
    name = STREAM_GROUPS.get(name, name)
    return name if name in STREAMS else "other"
