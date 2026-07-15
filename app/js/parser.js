// Rule ingestion: accepts pasted text or uploaded files in several formats
// (Splunk ESCU YAML, Sentinel analytic-rule YAML, Chronicle YARA-L, Sigma
// YAML, or a bare query) and extracts {name, language, query, existingTags}.
// Lightweight regex extraction — no YAML dependency.

function blockScalar(text, key) {
  const m = text.match(new RegExp(`^${key}:\\s*\\|?-?[ \\t]*$`, "m"));
  if (m) {
    const rest = text.slice(m.index + m[0].length).replace(/^\n/, "");
    const lines = [];
    for (const line of rest.split("\n")) {
      if (line.trim() === "" || /^[ \t]/.test(line)) lines.push(line);
      else break;
    }
    while (lines.length && lines[lines.length - 1].trim() === "") lines.pop();
    const indents = lines.filter((l) => l.trim()).map((l) => l.length - l.trimStart().length);
    const pad = indents.length ? Math.min(...indents) : 0;
    return lines.map((l) => l.slice(pad)).join("\n");
  }
  const inline = text.match(new RegExp(`^${key}:\\s*(.+)$`, "m"));
  return inline ? inline[1].trim().replace(/^['"]|['"]$/g, "") : "";
}

function extractTechniqueIds(text) {
  return [...new Set(text.match(/\bT\d{4}(?:\.\d{3})?\b/g) || [])];
}

export function parseRuleText(text, filename = "") {
  text = text.replace(/^﻿/, "");
  const lower = filename.toLowerCase();

  // Chronicle YARA-L
  if (lower.endsWith(".yaral") || /^\s*rule\s+\w+\s*\{/m.test(text)) {
    const name = (text.match(/^\s*rule\s+(\w+)/m) || [])[1] || filename || "yaral_rule";
    const mitreLines = text.match(/mitre[^\n]*"[^"]+"/gi) || [];
    return {
      name,
      language: "YARA-L",
      query: text,
      existingTags: extractTechniqueIds(mitreLines.join(" ")),
    };
  }

  // Sentinel analytic rule YAML (has query: + relevantTechniques or KQL markers)
  if (/^query:\s*\|/m.test(text) || /relevantTechniques:/.test(text)) {
    const tagsSection = (text.match(/relevantTechniques:\s*\n((?:\s+-\s+\S+\n?)+)/) || [])[1] || "";
    return {
      name: blockScalar(text, "name") || filename || "sentinel_rule",
      language: "KQL",
      query: blockScalar(text, "query") || text,
      existingTags: extractTechniqueIds(tagsSection),
    };
  }

  // Splunk ESCU YAML (has search: block)
  if (/^search:\s/m.test(text)) {
    const mitreSection = text.includes("mitre_attack_id")
      ? text.slice(text.indexOf("mitre_attack_id"), text.indexOf("mitre_attack_id") + 500)
      : "";
    return {
      name: blockScalar(text, "name") || filename || "splunk_rule",
      language: "SPL",
      query: blockScalar(text, "search") || text,
      existingTags: extractTechniqueIds(mitreSection),
    };
  }

  // Sigma YAML (detection: block)
  if (/^detection:\s*$/m.test(text) && /^logsource:\s*$/m.test(text)) {
    const tagLines = (text.match(/tags:\s*\n((?:\s+-\s+\S+\n?)+)/) || [])[1] || "";
    return {
      name: blockScalar(text, "title") || filename || "sigma_rule",
      language: "Sigma",
      query: text,
      existingTags: extractTechniqueIds(tagLines.replace(/attack\.t(\d{4})/gi, "T$1")),
    };
  }

  // Bare query — guess the language from syntax.
  // Check distinctive markers before ambiguous ones: `| where` is valid in
  // BOTH SPL and KQL, so KQL-only tables/operators and SPL-only `index=`/
  // `sourcetype=` must be tested first.
  let language = "unknown";
  const kqlMarkers = /\|\s*(summarize|project|extend|mv-expand|make-series)\b|\b(SecurityEvent|DeviceProcessEvents|DeviceNetworkEvents|SigninLogs|AuditLogs|CommonSecurityLog|Syslog|OfficeActivity|AzureActivity)\b|\bbin\s*\(|==|!=/;
  const splMarkers = /\bindex\s*=|\bsourcetype\s*=|\|\s*(stats|tstats|eval|rename|rex|lookup|dedup|makeresults|tstats)\b|EventCode\s*=/;
  if (/\$\w+\.metadata\./.test(text) || /\bevents:\s|\bcondition:\s|\bmeta:\s/.test(text)) language = "YARA-L";
  else if (kqlMarkers.test(text) && !splMarkers.test(text)) language = "KQL";
  else if (splMarkers.test(text)) language = "SPL";
  else if (/\|\s*where\b/.test(text)) language = "KQL"; // lone `| where` leans KQL

  const firstLine = text.trim().split("\n")[0].slice(0, 60);
  return {
    name: filename || firstLine || "pasted_rule",
    language,
    query: text.trim(),
    existingTags: [],
  };
}

// Split a pasted blob that may contain multiple rules separated by blank-line
// runs of 3+ or "---" document separators. Conservative: only splits on ---.
export function splitDocuments(text) {
  const parts = text.split(/^---\s*$/m).map((p) => p.trim()).filter(Boolean);
  return parts.length ? parts : [text];
}
