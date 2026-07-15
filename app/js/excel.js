// Excel/CSV import and report exports. Uses SheetJS (vendored, global XLSX).

// ---------------------------------------------------------------- import

// Parse a workbook file into {sheetName, headers, rows} for the first
// non-empty sheet. rows are objects keyed by header.
export async function parseWorkbook(file) {
  const buf = await file.arrayBuffer();
  const wb = XLSX.read(buf, { type: "array" });
  for (const name of wb.SheetNames) {
    const rows = XLSX.utils.sheet_to_json(wb.Sheets[name], { defval: "" });
    if (rows.length) {
      return { sheetName: name, headers: Object.keys(rows[0]), rows };
    }
  }
  throw new Error("No data rows found in the workbook.");
}

// Guess which header holds what, by common column-name patterns.
export function guessColumns(headers) {
  const find = (patterns) =>
    headers.find((h) => patterns.some((p) => h.toLowerCase().replace(/[_\s-]/g, "").includes(p))) || "";
  return {
    name: find(["rulename", "name", "title", "detection", "alertname", "usecase"]),
    query: find(["query", "search", "spl", "kql", "logic", "rule", "syntax", "code"]),
    tags: find(["mitre", "technique", "ttp", "attack", "tactic"]),
    description: find(["description", "desc", "notes", "summary"]),
  };
}

export function rowsToRules(rows, cols) {
  const rules = [];
  for (const row of rows) {
    const query = String(row[cols.query] || "").trim();
    if (!query) continue;
    const tags = cols.tags ? String(row[cols.tags] || "") : "";
    rules.push({
      name: String(row[cols.name] || "").trim() || query.split("\n")[0].slice(0, 60),
      query,
      description: cols.description ? String(row[cols.description] || "").trim() : "",
      existingTags: [...new Set(tags.match(/\bT\d{4}(?:\.\d{3})?\b/g) || [])],
    });
  }
  return rules;
}

// ---------------------------------------------------------------- exports

function activeMappings(rule) {
  return rule.mappings.filter((m) => m.status !== "rejected");
}

// Enriched workbook: Rules (one row per rule, TTPs joined), Mappings
// (one row per rule-technique pair), Coverage Summary (per technique).
export function buildWorkbook(rules, byId, coverage, tacticsLabel) {
  const wb = XLSX.utils.book_new();

  const rulesRows = rules.map((r) => {
    const ms = activeMappings(r);
    return {
      "Rule Name": r.name,
      Language: r.language,
      "Techniques Covered": ms.map((m) => m.techId).join("; "),
      "Technique Names": ms.map((m) => byId[m.techId]?.name || "").join("; "),
      Tactics: [...new Set(ms.flatMap((m) => byId[m.techId]?.tactics || []))].map(tacticsLabel).join("; "),
      "Confirmed": ms.filter((m) => m.status === "confirmed").map((m) => m.techId).join("; "),
      "Suggested (unreviewed)": ms.filter((m) => m.status === "suggested").map((m) => m.techId).join("; "),
      Query: r.query,
    };
  });
  XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(rulesRows), "Rules");

  const mappingRows = rules.flatMap((r) =>
    r.mappings.map((m) => ({
      "Rule Name": r.name,
      Language: r.language,
      "Technique ID": m.techId,
      "Technique Name": byId[m.techId]?.name || "",
      Tactics: (byId[m.techId]?.tactics || []).map(tacticsLabel).join("; "),
      Status: m.status,
      Confidence: m.confidence,
      Source: m.source,
      Rationale: m.rationale,
    }))
  );
  XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(mappingRows), "Mappings");

  const summaryRows = [...coverage.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([tid, c]) => ({
      "Technique ID": tid,
      "Technique Name": byId[tid]?.name || "",
      Tactics: (byId[tid]?.tactics || []).map(tacticsLabel).join("; "),
      "Confirmed Rules": c.confirmed,
      "Suggested Rules": c.suggested,
      "Covered By": c.rules.map(({ rule }) => rule.name).join("; "),
    }));
  XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(summaryRows), "Coverage Summary");

  return wb;
}

export function downloadWorkbook(wb) {
  XLSX.writeFile(wb, `ttp_coverage_${new Date().toISOString().slice(0, 10)}.xlsx`);
}

export function downloadCsv(rules, byId) {
  const rows = rules.flatMap((r) =>
    r.mappings.map((m) => ({
      rule_name: r.name,
      language: r.language,
      technique_id: m.techId,
      technique_name: byId[m.techId]?.name || "",
      status: m.status,
      confidence: m.confidence,
      source: m.source,
      rationale: m.rationale,
    }))
  );
  const csv = XLSX.utils.sheet_to_csv(XLSX.utils.json_to_sheet(rows));
  downloadBlob(csv, `ttp_mappings_${new Date().toISOString().slice(0, 10)}.csv`, "text/csv");
}

export function downloadBlob(content, filename, type) {
  const blob = new Blob([content], { type });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

// ---------------------------------------------------------------- HTML report

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export function buildHtmlReport({ rules, byId, coverage, tactics, tacticsLabel }) {
  const date = new Date().toISOString().slice(0, 10);
  const confirmedTechs = new Set();
  const suggestedTechs = new Set();
  for (const [tid, c] of coverage) (c.confirmed ? confirmedTechs : suggestedTechs).add(tid);

  // per-tactic coverage of parent techniques
  const tacticRows = tactics.map(([slug, label]) => {
    const parents = Object.values(byId).filter((t) => !t.id.includes(".") && t.tactics.includes(slug));
    const coveredParents = parents.filter((t) =>
      [...coverage.keys()].some((tid) => tid.split(".")[0] === t.id && coverage.get(tid).confirmed)
    );
    const suggestedParents = parents.filter((t) =>
      !coveredParents.includes(t) &&
      [...coverage.keys()].some((tid) => tid.split(".")[0] === t.id)
    );
    const pct = parents.length ? Math.round((coveredParents.length / parents.length) * 100) : 0;
    return { label, total: parents.length, confirmed: coveredParents.length, suggested: suggestedParents.length, pct };
  });

  const ruleRows = rules.map((r) => {
    const ms = r.mappings.filter((m) => m.status !== "rejected");
    return `<tr><td>${esc(r.name)}</td><td>${esc(r.language)}</td><td>${ms
      .map((m) => `<span class="tag ${m.status}">${m.techId} ${esc(byId[m.techId]?.name || "")}</span>`)
      .join(" ")}</td></tr>`;
  }).join("");

  const gapRows = tactics.map(([slug, label]) => {
    const uncovered = Object.values(byId).filter(
      (t) => !t.id.includes(".") && t.tactics.includes(slug) &&
        ![...coverage.keys()].some((tid) => tid.split(".")[0] === t.id)
    );
    return uncovered.length
      ? `<h4>${esc(label)} (${uncovered.length} uncovered)</h4><p>${uncovered.map((t) => `${t.id} ${esc(t.name)}`).join(" · ")}</p>`
      : "";
  }).join("");

  return `<!doctype html><html><head><meta charset="utf-8"><title>TTP Coverage Report — ${date}</title>
<style>
body{font:14px/1.5 "Segoe UI",sans-serif;color:#1c2430;max-width:1100px;margin:24px auto;padding:0 16px}
h1{border-bottom:3px solid #2e7d32;padding-bottom:8px} h2{margin-top:32px}
table{border-collapse:collapse;width:100%;margin:12px 0} th,td{border:1px solid #cbd5e0;padding:6px 10px;text-align:left;vertical-align:top;font-size:13px}
th{background:#eef2f7} .bar{background:#e3e8ee;border-radius:4px;height:14px;min-width:120px;position:relative}
.bar i{display:block;height:100%;background:#2e7d32;border-radius:4px}
.tag{display:inline-block;font-size:11px;border-radius:8px;padding:1px 7px;margin:1px;background:#fff3d6;border:1px solid #e0a53a}
.tag.confirmed{background:#dff3e5;border-color:#2e9e5b}
.kpi{display:inline-block;background:#eef2f7;border-radius:8px;padding:12px 20px;margin-right:12px;text-align:center}
.kpi b{display:block;font-size:26px} .muted{color:#64748b;font-size:12px}
@media print{.kpi{border:1px solid #cbd5e0}}
</style></head><body>
<h1>🛡 TTP Coverage Report</h1>
<p class="muted">Generated ${date} by TTP Coverage Mapper. Confirmed = human-reviewed mapping; Suggested = automated mapping awaiting review.</p>
<div>
  <span class="kpi"><b>${rules.length}</b>detection rules</span>
  <span class="kpi"><b>${confirmedTechs.size}</b>techniques confirmed</span>
  <span class="kpi"><b>${suggestedTechs.size}</b>techniques suggested</span>
</div>
<h2>Coverage by tactic (parent techniques, confirmed)</h2>
<table><tr><th>Tactic</th><th>Confirmed</th><th>Suggested</th><th>Total</th><th style="width:200px">Coverage</th></tr>
${tacticRows.map((t) => `<tr><td>${esc(t.label)}</td><td>${t.confirmed}</td><td>${t.suggested}</td><td>${t.total}</td>
<td><div class="bar"><i style="width:${t.pct}%"></i></div> ${t.pct}%</td></tr>`).join("")}
</table>
<h2>Detection rules and covered TTPs</h2>
<table><tr><th>Rule</th><th>Language</th><th>Techniques covered</th></tr>${ruleRows}</table>
<h2>Coverage gaps</h2>${gapRows}
</body></html>`;
}
