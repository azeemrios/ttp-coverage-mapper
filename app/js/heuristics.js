// Heuristic layer of the hybrid TTP-mapping engine (JS port of engine/heuristics.py).
// Extracts structural signals from a SIEM query, maps them to ATT&CK data
// components, and produces a ranked candidate technique list for the LLM layer.

const SIGNALS = [
  [/EventCode=4688|EventID.{0,4}4688|Sysmon.{0,10}EventCode=1\b|DeviceProcessEvents|Processes\b|process_launch|PROCESS_LAUNCH|Endpoint\.Processes|process\.command_line|InitiatingProcess/i,
    "process creation telemetry", ["Process Creation", "Command Execution"]],
  [/cmdline|command_line|CommandLine|process=.*\.exe|parent_process/i,
    "command-line inspection", ["Command Execution", "Process Creation"]],
  [/powershell|pwsh|EventCode=4104|ScriptBlockText|DeviceEvents.*PowerShell/i,
    "PowerShell / script telemetry", ["Script Execution", "Command Execution"]],
  [/\bbash\b|\/bin\/sh|auditd|SYSCALL|execve/i,
    "Linux audit / shell execution", ["Command Execution", "Process Creation"]],
  [/reg\.exe|reg add|Registry|registry_key|RegistryEvents|EventCode=451[46]|Sysmon.{0,10}1[234]\b|DeviceRegistryEvents|SetValue/i,
    "Windows registry activity", ["Windows Registry Key Modification", "Windows Registry Key Creation", "Windows Registry Key Access"]],
  [/file_create|FileCreat|DeviceFileEvents|file_path|TargetFilename|file\.full_path|FILE_CREATION|FILE_MODIFICATION/i,
    "file creation/modification telemetry", ["File Creation", "File Modification"]],
  [/file_access|FileAccessed|FILE_READ|file read/i,
    "file access telemetry", ["File Access"]],
  [/dest_port|DestinationPort|RemotePort|DeviceNetworkEvents|NetworkConnection|netconn|NETWORK_CONNECTION|network\.|netflow|firewall|W3CIISLog|CommonSecurityLog|dst_port/i,
    "network connection telemetry", ["Network Connection Creation", "Network Traffic Flow", "Network Traffic Content"]],
  [/\bdns\b|DnsEvents|NETWORK_DNS|query_name|domain_name/i,
    "DNS telemetry", ["Active DNS", "Passive DNS", "Network Traffic Content"]],
  [/smb|\\\\|admin\$|c\$|named.?pipe|IPC\$|port.{0,4}445/i,
    "SMB / named pipe activity", ["Network Share Access", "Named Pipe Metadata", "Network Connection Creation"]],
  [/https?:\/\/|url=|UrlEntity|proxy|user_agent|UserAgent/i,
    "web/proxy telemetry", ["Network Traffic Content"]],
  [/EventCode=462[45]|EventID.{0,4}462[45]|SigninLogs|signin|logon|LogonEvents|AuthenticationEvents|USER_LOGIN|failed.{0,10}(login|logon|auth)|4771|4776/i,
    "authentication / logon telemetry", ["Logon Session Creation", "User Account Authentication"]],
  [/user.{0,10}(add|creat)|4720|USER_CREATION|IAM|iam\.|setIamPolicy|AddUser|New-.*User|account_creat/i,
    "account creation/modification", ["User Account Creation", "User Account Modification"]],
  [/role|privilege|permission|admin.{0,10}(add|grant)|4728|4732|GROUP_MODIFICATION|group.{0,8}(add|modif)/i,
    "group/role/privilege modification", ["Group Modification", "User Account Modification"]],
  [/sc\.exe|service.{0,10}(creat|start|install)|7045|4697|systemctl|service_|New-Service|SERVICE_/i,
    "service creation/start", ["Service Creation", "Service Modification", "Service Metadata"]],
  [/schtasks|scheduled.?task|4698|crontab|\bcron\b|at\.exe|SCHEDULED_TASK/i,
    "scheduled task / cron activity", ["Scheduled Job Creation", "Scheduled Job Modification", "File Modification"]],
  [/1102\b|log.{0,10}clear|wevtutil|audit.{0,15}(disab|delet|remov|stop|exempt)|SetAuditPolicy|logging.{0,15}(disab|remov)/i,
    "audit/log tampering", ["Host Status", "Cloud Service Modification", "Firewall Disable"]],
  [/defender|amsi|tamper|protection.{0,10}disab|SecurityHealth/i,
    "security tool tampering", ["Host Status", "Process Termination", "Windows Registry Key Modification"]],
  [/protoPayload|methodName|gcp\.|googleapis|cloudaudit|AuditLogs|AzureActivity|CloudTrail|eventName/i,
    "cloud control-plane audit log", ["Cloud Service Modification", "Cloud Service Enumeration", "Cloud Service Metadata"]],
  [/storage\.|bucket|blob|S3|BigQuery|dataset/i,
    "cloud storage activity", ["Cloud Storage Access", "Cloud Storage Modification", "Cloud Storage Enumeration"]],
  [/compute\.|instance|vm\.|virtual.?machine/i,
    "cloud compute activity", ["Instance Creation", "Instance Modification", "Instance Metadata"]],
  [/kms|decrypt|key.?ring/i,
    "cloud KMS activity", ["Cloud Service Metadata", "Cloud Storage Access"]],
  [/firewall.{0,15}(rule|open|modif|creat)|security.?group/i,
    "firewall rule modification", ["Firewall Rule Modification", "Firewall Disable"]],
  [/base64|decode|encodedcommand|FromBase64/i,
    "encoding/obfuscation indicators", ["Command Execution", "Script Execution", "File Metadata"]],
  [/kext|kernel.?(module|ext)|insmod|modprobe|driver/i,
    "kernel module / driver load", ["Kernel Module Load", "Driver Load"]],
  [/wmi|wmic|Win32_/i,
    "WMI activity", ["WMI Creation", "Command Execution", "OS API Execution"]],
  [/archive|\b7z|zip|rar\b|compress/i,
    "archive/compression activity", ["File Creation", "Command Execution"]],
  [/curl|wget|Invoke-WebRequest|certutil.{0,20}url|bitsadmin|Start-BitsTransfer/i,
    "download utility usage", ["Command Execution", "Network Traffic Content", "File Creation"]],
  [/auditConfig|DeleteSink|logging\.(sink|delete)|log.?bucket.{0,15}delet|UpdateSink/i,
    "cloud logging configuration change", ["Cloud Service Modification", "Cloud Service Disable"]],
  [/Default Domain|SYSVOL|group.?policy|GPO|gpupdate/i,
    "group policy modification", ["Active Directory Object Modification", "File Modification"]],
  [/VirtualDirectory|webshell|ExternalUrl|w3wp|aspx/i,
    "web application / webshell indicators", ["Application Log Content", "File Creation", "Process Creation"]],
  [/public|allUsers|allAuthenticatedUsers|anonymous|0\.0\.0\.0\/0|world.?read/i,
    "public exposure / anonymous access", ["Cloud Storage Modification", "Cloud Service Modification", "Firewall Rule Modification", "Image Metadata"]],
];

const PLATFORM_HINTS = [
  [/gcp|googleapis|protoPayload|CloudTrail|AzureActivity|SigninLogs|AuditLogs|azuread/i, ["IaaS", "SaaS", "Identity Provider", "Office Suite"]],
  [/auditd|\/etc\/|\/var\/|\/bin\/|linux|crontab|systemctl/i, ["Linux"]],
  [/macos|kext|plist|launchd/i, ["macOS"]],
  [/EventCode=4|\.exe|registry|sysmon|windows|Device\w+Events|HKLM|HKCU/i, ["Windows"]],
];

const STOP_WORDS = new Set("the a an of to in for and or on at is are with from by as be this that".split(" "));

export class Heuristics {
  constructor(techniques) {
    this.techniques = techniques;
    const freq = {};
    for (const t of techniques) for (const ds of t.data_sources) freq[ds] = (freq[ds] || 0) + 1;
    this.dsFreq = freq;
  }

  dsWeight(component) {
    return 6.0 / Math.sqrt(this.dsFreq[component] || 1);
  }

  extractSignals(query) {
    const signals = [];
    const comps = new Set();
    for (const [re, label, components] of SIGNALS) {
      if (re.test(query)) {
        signals.push(label);
        components.forEach((c) => comps.add(c));
      }
    }
    const platforms = new Set();
    for (const [re, plats] of PLATFORM_HINTS) {
      if (re.test(query)) plats.forEach((p) => platforms.add(p));
    }
    return { signals, comps, platforms };
  }

  rankCandidates(query, topN = 45) {
    const { signals, comps, platforms } = this.extractSignals(query);
    const qlow = query.toLowerCase();
    const scored = [];
    for (const t of this.techniques) {
      let score = 0;
      for (const ds of t.data_sources) if (comps.has(ds)) score += this.dsWeight(ds);
      const toks = (t.name.toLowerCase().match(/[a-z]{3,}/g) || []).filter((w) => !STOP_WORDS.has(w));
      const hits = toks.filter((w) => qlow.includes(w)).length;
      if (toks.length && hits) score += (3.0 * hits) / toks.length + hits;
      if (platforms.size) {
        const overlap = t.platforms.some((p) => platforms.has(p));
        if (overlap) score += 1.0;
        else if (t.platforms.length) score -= 1.5;
      }
      if (score > 0) scored.push([score, t]);
    }
    scored.sort((a, b) => b[0] - a[0]);
    return {
      signals,
      platforms: [...platforms],
      candidates: scored.slice(0, topN).map(([s, t]) => ({ id: t.id, name: t.name, score: Math.round(s * 10) / 10 })),
    };
  }
}
