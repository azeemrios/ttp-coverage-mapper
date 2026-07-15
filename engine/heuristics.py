"""Heuristic layer of the hybrid TTP-mapping engine.

Extracts structural signals from a SIEM query (any dialect), maps them to
ATT&CK data components, and produces a ranked candidate technique list to
constrain the LLM layer.
"""

import json
import re
from pathlib import Path

BASE = Path(__file__).parent
TECHNIQUES = json.loads((BASE / "techniques.json").read_text(encoding="utf-8"))

# ---------------------------------------------------------------------------
# signal patterns: regex (case-insensitive) -> (human label, [ATT&CK data components])
# Covers Splunk SPL, Microsoft KQL, and Chronicle YARA-L/UDM idioms.
# ---------------------------------------------------------------------------
SIGNALS = [
    # --- process execution ---
    (r"EventCode=4688|EventID.{0,4}4688|Sysmon.{0,10}EventCode=1\b|DeviceProcessEvents|Processes\b|process_launch|PROCESS_LAUNCH|Endpoint\.Processes|process\.command_line|InitiatingProcess",
     "process creation telemetry", ["Process Creation", "Command Execution"]),
    (r"cmdline|command_line|CommandLine|process=.*\.exe|parent_process",
     "command-line inspection", ["Command Execution", "Process Creation"]),
    (r"powershell|pwsh|EventCode=4104|ScriptBlockText|DeviceEvents.*PowerShell",
     "PowerShell / script telemetry", ["Script Execution", "Command Execution"]),
    (r"\bbash\b|/bin/sh|auditd|SYSCALL|execve",
     "Linux audit / shell execution", ["Command Execution", "Process Creation"]),
    # --- registry ---
    (r"reg\.exe|reg add|Registry|registry_key|RegistryEvents|EventCode=451[46]|Sysmon.{0,10}1[234]\b|DeviceRegistryEvents|SetValue",
     "Windows registry activity", ["Windows Registry Key Modification", "Windows Registry Key Creation", "Windows Registry Key Access"]),
    # --- file ---
    (r"file_create|FileCreat|DeviceFileEvents|file_path|TargetFilename|file\.full_path|FILE_CREATION|FILE_MODIFICATION",
     "file creation/modification telemetry", ["File Creation", "File Modification"]),
    (r"file_access|FileAccessed|FILE_READ|file read",
     "file access telemetry", ["File Access"]),
    # --- network ---
    (r"dest_port|DestinationPort|RemotePort|DeviceNetworkEvents|NetworkConnection|netconn|NETWORK_CONNECTION|network\.|netflow|firewall|W3CIISLog|CommonSecurityLog|dst_port",
     "network connection telemetry", ["Network Connection Creation", "Network Traffic Flow", "Network Traffic Content"]),
    (r"\bdns\b|DnsEvents|NETWORK_DNS|query_name|domain_name",
     "DNS telemetry", ["Active DNS", "Passive DNS", "Network Traffic Content"]),
    (r"smb|\\\\\\\\|admin\$|c\$|named.?pipe|IPC\$|port.{0,4}445",
     "SMB / named pipe activity", ["Network Share Access", "Named Pipe Metadata", "Network Connection Creation"]),
    (r"http[s]?://|url=|UrlEntity|proxy|user_agent|UserAgent",
     "web/proxy telemetry", ["Network Traffic Content"]),
    # --- authentication ---
    (r"EventCode=462[45]|EventID.{0,4}462[45]|SigninLogs|signin|logon|LogonEvents|AuthenticationEvents|USER_LOGIN|failed.{0,10}(login|logon|auth)|4771|4776",
     "authentication / logon telemetry", ["Logon Session Creation", "User Account Authentication"]),
    # --- accounts / IAM ---
    (r"user.{0,10}(add|creat)|4720|USER_CREATION|IAM|iam\.|setIamPolicy|AddUser|New-.*User|account_creat",
     "account creation/modification", ["User Account Creation", "User Account Modification"]),
    (r"role|privilege|permission|admin.{0,10}(add|grant)|4728|4732|GROUP_MODIFICATION|group.{0,8}(add|modif)",
     "group/role/privilege modification", ["Group Modification", "User Account Modification"]),
    # --- services / scheduled tasks ---
    (r"sc\.exe|service.{0,10}(creat|start|install)|7045|4697|systemctl|service_|New-Service|SERVICE_",
     "service creation/start", ["Service Creation", "Service Modification", "Service Metadata"]),
    (r"schtasks|scheduled.?task|4698|crontab|\bcron\b|at\.exe|SCHEDULED_TASK",
     "scheduled task / cron activity", ["Scheduled Job Creation", "Scheduled Job Modification", "File Modification"]),
    # --- logging / defense tampering ---
    (r"1102\b|log.{0,10}clear|wevtutil|audit.{0,15}(disab|delet|remov|stop|exempt)|SetAuditPolicy|logging.{0,15}(disab|remov)",
     "audit/log tampering", ["Host Status", "Cloud Service Modification", "Firewall Disable"]),
    (r"defender|amsi|tamper|protection.{0,10}disab|SecurityHealth",
     "security tool tampering", ["Host Status", "Process Termination", "Windows Registry Key Modification"]),
    # --- cloud control plane ---
    (r"protoPayload|methodName|gcp\.|googleapis|cloudaudit|AuditLogs|AzureActivity|CloudTrail|eventName",
     "cloud control-plane audit log", ["Cloud Service Modification", "Cloud Service Enumeration", "Cloud Service Metadata"]),
    (r"storage\.|bucket|blob|S3|BigQuery|dataset",
     "cloud storage activity", ["Cloud Storage Access", "Cloud Storage Modification", "Cloud Storage Enumeration"]),
    (r"compute\.|instance|vm\.|virtual.?machine",
     "cloud compute activity", ["Instance Creation", "Instance Modification", "Instance Metadata"]),
    (r"kms|decrypt|key.?ring",
     "cloud KMS activity", ["Cloud Service Metadata", "Cloud Storage Access"]),
    (r"firewall.{0,15}(rule|open|modif|creat)|security.?group",
     "firewall rule modification", ["Firewall Rule Modification", "Firewall Disable"]),
    # --- misc high-signal ---
    (r"base64|decode|encodedcommand|FromBase64",
     "encoding/obfuscation indicators", ["Command Execution", "Script Execution", "File Metadata"]),
    (r"kext|kernel.?(module|ext)|insmod|modprobe|driver",
     "kernel module / driver load", ["Kernel Module Load", "Driver Load"]),
    (r"wmi|wmic|Win32_",
     "WMI activity", ["WMI Creation", "Command Execution", "OS API Execution"]),
    (r"archive|\b7z|zip|rar\b|compress",
     "archive/compression activity", ["File Creation", "Command Execution"]),
    (r"curl|wget|Invoke-WebRequest|certutil.{0,20}url|bitsadmin|Start-BitsTransfer",
     "download utility usage", ["Command Execution", "Network Traffic Content", "File Creation"]),
    (r"auditConfig|DeleteSink|logging\.(sink|delete)|log.?bucket.{0,15}delet|UpdateSink",
     "cloud logging configuration change", ["Cloud Service Modification", "Cloud Service Disable"]),
    (r"Default Domain|SYSVOL|group.?policy|GPO|gpupdate",
     "group policy modification", ["Active Directory Object Modification", "File Modification"]),
    (r"VirtualDirectory|webshell|ExternalUrl|w3wp|aspx",
     "web application / webshell indicators", ["Application Log Content", "File Creation", "Process Creation"]),
    (r"public|allUsers|allAuthenticatedUsers|anonymous|0\.0\.0\.0/0|world.?read",
     "public exposure / anonymous access", ["Cloud Storage Modification", "Cloud Service Modification", "Firewall Rule Modification", "Image Metadata"]),
]

PLATFORM_HINTS = [
    (r"gcp|googleapis|protoPayload|CloudTrail|AzureActivity|SigninLogs|AuditLogs|azuread", {"IaaS", "SaaS", "Identity Provider", "Office Suite"}),
    (r"auditd|/etc/|/var/|/bin/|linux|crontab|systemctl", {"Linux"}),
    (r"macos|osquery.*darwin|kext|plist|launchd", {"macOS"}),
    (r"EventCode=4|\.exe|registry|sysmon|windows|Device\w+Events|HKLM|HKCU", {"Windows"}),
]

STOP = set("the a an of to in for and or on at is are with from by as be this that".split())

# inverse-frequency weight: a rare data component ("Kernel Module Load")
# is far more discriminative than a ubiquitous one ("Process Creation")
from collections import Counter
_DS_FREQ = Counter(ds for t in TECHNIQUES for ds in t["data_sources"])

def ds_weight(component):
    return 6.0 / (_DS_FREQ.get(component, 1) ** 0.5)


def extract_signals(query):
    found = []
    comps = set()
    for pat, label, components in SIGNALS:
        if re.search(pat, query, re.I):
            found.append(label)
            comps.update(components)
    platforms = set()
    for pat, plats in PLATFORM_HINTS:
        if re.search(pat, query, re.I):
            platforms.update(plats)
    return found, comps, platforms


def name_tokens(name):
    return [w for w in re.findall(r"[a-z]{3,}", name.lower()) if w not in STOP]


def rank_candidates(query, top_n=45):
    signals, comps, platforms = extract_signals(query)
    qlow = query.lower()
    scored = []
    for t in TECHNIQUES:
        score = 0.0
        ds_hits = comps & set(t["data_sources"])
        score += sum(ds_weight(c) for c in ds_hits)
        # lexical: technique-name words appearing in the query
        toks = name_tokens(t["name"])
        hits = sum(1 for w in toks if w in qlow)
        if toks and hits:
            score += 3.0 * hits / len(toks) + hits
        # platform agreement
        if platforms and set(t["platforms"]) & platforms:
            score += 1.0
        elif platforms and t["platforms"] and not set(t["platforms"]) & platforms:
            score -= 1.5
        if score > 0:
            scored.append((score, t))
    scored.sort(key=lambda x: -x[0])
    return signals, sorted(platforms), [
        {"id": t["id"], "name": t["name"], "score": round(s, 1)}
        for s, t in scored[:top_n]
    ]


if __name__ == "__main__":
    import sys
    blind = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    out = {}
    for r in blind:
        signals, platforms, cands = rank_candidates(r["query"])
        out[r["id"]] = {"signals": signals, "platforms": platforms, "candidates": cands}
    dest = Path(sys.argv[2])
    dest.write_text(json.dumps(out, indent=1), encoding="utf-8")
    ncand = sum(len(v["candidates"]) for v in out.values()) / len(out)
    print(f"{len(out)} rules -> {dest}  (avg {ncand:.0f} candidates/rule)")
