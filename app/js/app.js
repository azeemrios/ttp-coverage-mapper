import { Heuristics } from "./heuristics.js";
import { parseRuleText, splitDocuments } from "./parser.js";
import { mapRule, generateDetections } from "./llm.js";
import { Matrix, TACTICS } from "./matrix.js";
import { parseWorkbook, guessColumns, rowsToRules, buildWorkbook, downloadWorkbook, downloadCsv, downloadBlob, buildHtmlReport } from "./excel.js";

const $ = (sel) => document.querySelector(sel);

const state = {
  techniques: [],
  byId: {},
  revoked: {},
  rules: [],
  nextId: 1,
  selectMode: false,
  selected: new Set(),
  settings: {
    apiKey: localStorage.getItem("ttp.apiKey") || "",
    model: localStorage.getItem("ttp.model") || "claude-opus-4-8",
  },
};

const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

let heuristics, matrix;

// ---------------------------------------------------------------- init
async function init() {
  const [techniques, revoked] = await Promise.all([
    fetch("data/techniques.json").then((r) => r.json()),
    fetch("data/revoked_map.json").then((r) => r.json()),
  ]);
  state.techniques = techniques;
  state.byId = Object.fromEntries(techniques.map((t) => [t.id, t]));
  state.revoked = revoked;
  heuristics = new Heuristics(techniques);
  matrix = new Matrix(techniques, $("#matrix"), onCellClick);
  matrix.render();
  restoreSession();
  bindUI();
  refresh();
}

function normalizeTech(id) {
  return state.revoked[id] || id;
}

// ---------------------------------------------------------------- rules
function addRule(parsed) {
  const rule = {
    id: state.nextId++,
    ...parsed,
    existingTags: parsed.existingTags.map(normalizeTech).filter((t) => state.byId[t]),
    mappings: [],
    status: "pending",
    error: null,
  };
  for (const t of rule.existingTags) {
    rule.mappings.push({ techId: t, source: "existing", confidence: "high", rationale: "Tagged in the imported rule metadata.", status: "confirmed" });
  }
  state.rules.push(rule);
  analyzeRule(rule);
  return rule;
}

async function analyzeRule(rule) {
  rule.status = "analyzing";
  refresh();
  const h = heuristics.rankCandidates(rule.query);
  rule.signals = h.signals;
  try {
    if (state.settings.apiKey) {
      const result = await mapRule(state.settings, rule, h);
      const seen = new Set(rule.mappings.map((m) => m.techId));
      const add = (m, isPrimary) => {
        const tid = normalizeTech(m.id);
        if (!state.byId[tid] || seen.has(tid)) return;
        seen.add(tid);
        rule.mappings.push({ techId: tid, source: "llm", isPrimary, confidence: m.confidence, rationale: m.rationale, status: "suggested" });
      };
      add(result.primary, true);
      (result.secondary || []).forEach((m) => add(m, false));
    } else {
      // heuristic-only fallback: top candidates as low-confidence suggestions
      const seen = new Set(rule.mappings.map((m) => m.techId));
      for (const c of h.candidates.slice(0, 3)) {
        if (seen.has(c.id)) continue;
        rule.mappings.push({ techId: c.id, source: "heuristic", confidence: "low", rationale: `Heuristic data-source match (score ${c.score}). Add an API key in Settings for full analysis.`, status: "suggested" });
      }
    }
    rule.status = "done";
  } catch (e) {
    rule.status = "error";
    rule.error = e.message;
  }
  refresh();
  saveSession();
}

function coverageMap() {
  const cov = new Map();
  for (const rule of state.rules) {
    for (const m of rule.mappings) {
      if (m.status === "rejected") continue;
      const c = cov.get(m.techId) || { confirmed: 0, suggested: 0, rules: [] };
      if (m.status === "confirmed") c.confirmed++;
      else c.suggested++;
      c.rules.push({ rule, mapping: m });
      cov.set(m.techId, c);
    }
  }
  return cov;
}

// ---------------------------------------------------------------- render
function refresh() {
  renderRules();
  const cov = coverageMap();
  matrix.applyCoverage(cov);
  const uniq = new Set([...cov.keys()].map((t) => t.split(".")[0]));
  const confirmed = new Set();
  for (const [tid, c] of cov) if (c.confirmed) confirmed.add(tid.split(".")[0]);
  $("#stats").textContent = state.rules.length
    ? `${state.rules.length} rules · ${uniq.size} techniques touched · ${confirmed.size} confirmed`
    : "";
}

function confBadge(m) {
  const src = m.source === "existing" ? "tagged" : m.source === "heuristic" ? "heuristic" : m.confidence;
  return `<span class="conf conf-${m.source === "existing" ? "high" : m.confidence}">${src}</span>`;
}

function renderRules() {
  const list = $("#rule-list");
  list.innerHTML = "";
  for (const rule of [...state.rules].reverse()) {
    const div = document.createElement("div");
    div.className = "rule-card";
    const mappingHtml = rule.mappings
      .map((m, i) => {
        const t = state.byId[m.techId];
        return `<div class="mapping ${m.status}">
          <a class="tech-link" data-tech="${m.techId}">${m.techId}</a>
          <span class="mname">${t ? t.name : ""}</span>
          ${confBadge(m)}
          <span class="mapping-actions">
            <button data-act="confirm" data-rule="${rule.id}" data-idx="${rule.mappings.indexOf(m)}" title="Confirm" ${m.status === "confirmed" ? "disabled" : ""}>✓</button>
            <button data-act="reject" data-rule="${rule.id}" data-idx="${rule.mappings.indexOf(m)}" title="Reject" ${m.status === "rejected" ? "disabled" : ""}>✕</button>
          </span>
          <div class="rationale">${m.rationale}</div>
        </div>`;
      })
      .join("");
    const statusHtml =
      rule.status === "analyzing" ? '<span class="spin"></span> analyzing…'
      : rule.status === "error" ? `<span class="err">${rule.error}</span> <button data-act="retry" data-rule="${rule.id}">retry</button>`
      : `${rule.mappings.filter((m) => m.status !== "rejected").length} technique(s)`;
    div.innerHTML = `
      <div class="rule-head">
        <span class="rule-name" title="${rule.name}">${rule.name}</span>
        <span class="lang">${rule.language}</span>
        <button class="ghost" data-act="remove" data-rule="${rule.id}" title="Remove">🗑</button>
      </div>
      <div class="rule-status">${statusHtml}</div>
      <div class="mappings">${mappingHtml}</div>`;
    list.appendChild(div);
  }
}

// ---------------------------------------------------------------- technique detail
async function showTechnique(id) {
  const t = state.byId[id];
  if (!t) return;
  const cov = coverageMap();
  const panel = $("#detail");
  panel.classList.add("open");
  const subs = state.techniques.filter((s) => s.id.startsWith(id + "."));
  const related = [id, ...subs.map((s) => s.id)];
  const covering = related.flatMap((tid) => (cov.get(tid)?.rules || []).map((r) => ({ ...r, tid })));

  const coveringHtml = covering.length
    ? covering.map(({ rule, mapping, tid }) =>
        `<div class="cover-row ${mapping.status}"><b>${tid}</b> ← ${rule.name} ${confBadge(mapping)}<div class="rationale">${mapping.rationale}</div></div>`).join("")
    : '<p class="muted">No detection rules cover this technique yet.</p>';

  const subsHtml = subs.length
    ? `<div class="subs">${subs.map((s) => {
        const c = cov.get(s.id);
        const cls = c ? (c.confirmed ? "covered" : "suggested") : "";
        return `<span class="sub-chip ${cls}">${s.id} ${s.name}</span>`;
      }).join("")}</div>`
    : "";

  panel.innerHTML = `
    <button class="close" id="detail-close">×</button>
    <h2>${t.id} — ${t.name}</h2>
    <p class="muted">${t.tactics.map((x) => TACTICS.find(([s]) => s === x)?.[1] || x).join(" · ")} | ${t.platforms.join(", ")}</p>
    <p>${t.desc}</p>
    ${subsHtml}
    <h3>Coverage</h3>
    ${coveringHtml}
    <h3>Close the gap</h3>
    <button id="gen-btn" ${state.settings.apiKey ? "" : "disabled title='Add an API key in Settings'"}>Generate starter detections (SPL + KQL)</button>
    <div id="gen-out"></div>`;
  $("#detail-close").onclick = () => panel.classList.remove("open");
  $("#gen-btn")?.addEventListener("click", () =>
    runGeneration($("#gen-btn"), [t], $("#gen-out")));
}

// Render generated queries grouped by technique into a container, with copy
// buttons and a download-all control. Shared by the detail panel and the
// multi-select tray.
function renderQueries(container, queries) {
  if (!queries.length) {
    container.innerHTML = '<p class="muted">The model returned no queries. Try again.</p>';
    return;
  }
  const groups = {};
  for (const q of queries) (groups[q.technique_id] ||= []).push(q);
  const flat = Object.values(groups).flat();
  container.innerHTML =
    `<div class="gen-toolbar"><button id="gen-download" class="ghost">⬇ Download all (.md)</button></div>` +
    Object.entries(groups).map(([tid, qs]) => {
      const t = state.byId[tid];
      const header = state.byId[tid] ? `${tid} — ${esc(t.name)}` : esc(tid);
      return `<div class="gen-group"><h4>${header}</h4>` +
        qs.map((q) => `
          <div class="gen-query">
            <div class="gen-head"><span class="lang">${esc(q.language)}</span> ${esc(q.title)}
              <button class="copy-btn">copy</button></div>
            <pre>${esc(q.query)}</pre>
            <p class="muted">⚠ Starter query — tune index/table/field names for your environment. ${esc(q.notes)}</p>
          </div>`).join("") + `</div>`;
    }).join("");
  container.querySelectorAll(".copy-btn").forEach((b, i) => {
    b.onclick = () => { navigator.clipboard.writeText(flat[i].query); b.textContent = "copied"; setTimeout(() => (b.textContent = "copy"), 1200); };
  });
  container.querySelector("#gen-download").onclick = () => {
    const md = Object.entries(groups).map(([tid, qs]) => {
      const t = state.byId[tid];
      return `## ${tid} — ${t?.name || ""}\n\n` +
        qs.map((q) => `### ${q.language}: ${q.title}\n\n\`\`\`\n${q.query}\n\`\`\`\n\n> ${q.notes}\n`).join("\n");
    }).join("\n---\n\n");
    downloadBlob(`# Starter detections\n\nGenerated by TTP Coverage Mapper — tune before deploying.\n\n${md}`,
      `starter_detections_${new Date().toISOString().slice(0, 10)}.md`, "text/markdown");
  };
}

// Drive a generate button: disable, spin, call the API, render or show error.
async function runGeneration(btn, techniques, outEl) {
  const label = btn.textContent;
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span> generating…';
  outEl.innerHTML = "";
  try {
    const result = await generateDetections(state.settings, techniques);
    renderQueries(outEl, result.queries || []);
  } catch (e) {
    outEl.innerHTML = `<p class="err">${esc(e.message)}</p>`;
  }
  btn.disabled = false;
  btn.textContent = label;
}

// ---------------------------------------------------------------- multi-select
function onCellClick(id) {
  if (state.selectMode) toggleSelect(id);
  else showTechnique(id);
}

function toggleSelect(id) {
  if (state.selected.has(id)) state.selected.delete(id);
  else state.selected.add(id);
  matrix.applySelection(state.selected);
  renderTray();
}

function setSelectMode(on) {
  state.selectMode = on;
  document.body.classList.toggle("select-mode", on);
  const btn = $("#select-btn");
  btn.classList.toggle("active", on);
  btn.textContent = on ? "✓ Selecting — click techniques" : "🎯 Select TTPs";
  if (on) $("#detail").classList.remove("open");
  renderTray();
}

function renderTray() {
  const tray = $("#sel-tray");
  if (!state.selectMode || state.selected.size === 0) {
    tray.hidden = true;
    return;
  }
  tray.hidden = false;
  const chips = [...state.selected].map((id) =>
    `<span class="sel-chip">${id}<button data-unsel="${id}" title="Remove">×</button></span>`).join("");
  const many = state.selected.size > 10;
  tray.innerHTML = `
    <div class="sel-head">${state.selected.size} technique(s) selected${many ? ' <span class="err">(generating many at once may be slow — 10 or fewer recommended)</span>' : ""}</div>
    <div class="sel-chips">${chips}</div>
    <div class="sel-actions">
      <button id="sel-generate" class="primary" ${state.settings.apiKey ? "" : "disabled title='Add an API key in Settings'"}>Generate SPL + KQL for selected</button>
      <button id="sel-clear" class="ghost">Clear</button>
    </div>`;
  tray.querySelectorAll("[data-unsel]").forEach((b) => (b.onclick = () => toggleSelect(b.dataset.unsel)));
  $("#sel-clear").onclick = () => {
    state.selected.clear();
    matrix.applySelection(state.selected);
    renderTray();
  };
  $("#sel-generate").onclick = () => {
    const techs = [...state.selected].map((id) => state.byId[id]).filter(Boolean);
    const modal = $("#gen-modal");
    $("#gen-modal-title").textContent = `Starter detections for ${techs.length} technique(s)`;
    $("#gen-modal-out").innerHTML = "";
    modal.showModal();
    runGeneration($("#sel-generate"), techs, $("#gen-modal-out"));
  };
}

// ---------------------------------------------------------------- navigator export
function exportNavigator() {
  const cov = coverageMap();
  const layer = {
    name: "Detection coverage",
    versions: { attack: "18", navigator: "5.1.0", layer: "4.5" },
    domain: "enterprise-attack",
    description: "Generated by TTP Coverage Mapper",
    techniques: [...cov.entries()].map(([tid, c]) => ({
      techniqueID: tid,
      score: c.confirmed ? 2 : 1,
      color: c.confirmed ? "#2e7d32" : "#f9a825",
      comment: c.rules.map(({ rule }) => rule.name).join("; "),
      enabled: true,
    })),
    gradient: { colors: ["#f9a825", "#2e7d32"], minValue: 1, maxValue: 2 },
  };
  const blob = new Blob([JSON.stringify(layer, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "coverage_layer.json";
  a.click();
}

// ---------------------------------------------------------------- spreadsheet import
function importSpreadsheet(file) {
  return new Promise(async (resolve) => {
    let parsed;
    try {
      parsed = await parseWorkbook(file);
    } catch (e) {
      alert(`Could not read ${file.name}: ${e.message}`);
      return resolve();
    }
    const guess = guessColumns(parsed.headers);
    $("#mapping-info").textContent = `${file.name} — sheet "${parsed.sheetName}", ${parsed.rows.length} rows. Pick which columns hold what:`;
    const fill = (sel, guessVal, allowNone) => {
      const el = $(sel);
      el.innerHTML = (allowNone ? '<option value="">— none —</option>' : "") +
        parsed.headers.map((h) => `<option${h === guessVal ? " selected" : ""}>${h}</option>`).join("");
    };
    fill("#col-name", guess.name, true);
    fill("#col-query", guess.query, false);
    fill("#col-tags", guess.tags, true);
    fill("#col-desc", guess.description, true);

    const modal = $("#mapping-modal");
    modal.showModal();
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    modal.onclose = finish; // Cancel / Esc
    $("#mapping-import").onclick = () => {
      const rules = rowsToRules(parsed.rows, {
        name: $("#col-name").value,
        query: $("#col-query").value,
        tags: $("#col-tags").value,
        description: $("#col-desc").value,
      });
      for (const r of rules) {
        const lang = parseRuleText(r.query).language;
        addRule({ ...r, language: lang });
      }
      saveSession();
      modal.close();
      if (!rules.length) alert("No rows with a non-empty query were found.");
      finish();
    };
  });
}

// ---------------------------------------------------------------- persistence
function saveSession() {
  const slim = state.rules.map(({ id, name, language, query, existingTags, mappings, status, error }) =>
    ({ id, name, language, query, existingTags, mappings, status: status === "analyzing" ? "pending" : status, error }));
  localStorage.setItem("ttp.rules", JSON.stringify(slim));
}

function restoreSession() {
  try {
    const saved = JSON.parse(localStorage.getItem("ttp.rules") || "[]");
    state.rules = saved;
    state.nextId = Math.max(0, ...saved.map((r) => r.id)) + 1;
    for (const r of saved) if (r.status === "pending") analyzeRule(r);
  } catch { /* fresh start */ }
}

// ---------------------------------------------------------------- UI wiring
function bindUI() {
  $("#analyze-btn").onclick = () => {
    const text = $("#query-input").value.trim();
    if (!text) return;
    for (const doc of splitDocuments(text)) addRule(parseRuleText(doc));
    $("#query-input").value = "";
    saveSession();
  };

  $("#file-input").onchange = async (e) => {
    for (const file of e.target.files) {
      if (/\.(xlsx|xls|csv)$/i.test(file.name)) {
        await importSpreadsheet(file);
      } else {
        const text = await file.text();
        for (const doc of splitDocuments(text)) addRule(parseRuleText(doc, file.name));
      }
    }
    e.target.value = "";
    saveSession();
  };

  $("#rule-list").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-act]");
    if (btn) {
      const rule = state.rules.find((r) => r.id === +btn.dataset.rule);
      if (!rule) return;
      if (btn.dataset.act === "remove") state.rules = state.rules.filter((r) => r !== rule);
      else if (btn.dataset.act === "retry") return analyzeRule(rule);
      else rule.mappings[+btn.dataset.idx].status = btn.dataset.act === "confirm" ? "confirmed" : "rejected";
      refresh();
      saveSession();
      return;
    }
    const link = e.target.closest(".tech-link");
    if (link) showTechnique(link.dataset.tech);
  });

  // select mode
  $("#select-btn").onclick = () => setSelectMode(!state.selectMode);
  $("#gen-modal-close").onclick = () => $("#gen-modal").close();

  // download menu
  const menu = $("#download-menu");
  $("#download-btn").onclick = (e) => {
    e.stopPropagation();
    menu.hidden = !menu.hidden;
  };
  document.addEventListener("click", () => (menu.hidden = true));
  menu.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-dl]");
    if (!btn) return;
    menu.hidden = true;
    if (!state.rules.length && btn.dataset.dl !== "navigator") {
      alert("Add some detection rules first.");
      return;
    }
    const tacticsLabel = (slug) => TACTICS.find(([s]) => s === slug)?.[1] || slug;
    if (btn.dataset.dl === "xlsx") downloadWorkbook(buildWorkbook(state.rules, state.byId, coverageMap(), tacticsLabel));
    else if (btn.dataset.dl === "csv") downloadCsv(state.rules, state.byId);
    else if (btn.dataset.dl === "report") {
      const html = buildHtmlReport({ rules: state.rules, byId: state.byId, coverage: coverageMap(), tactics: TACTICS, tacticsLabel });
      downloadBlob(html, `ttp_coverage_report_${new Date().toISOString().slice(0, 10)}.html`, "text/html");
    } else exportNavigator();
  });

  $("#clear-btn").onclick = () => {
    if (!confirm("Remove all rules?")) return;
    state.rules = [];
    refresh();
    saveSession();
  };

  // settings modal
  $("#settings-btn").onclick = () => {
    $("#api-key").value = state.settings.apiKey;
    $("#model-select").value = state.settings.model;
    $("#settings-modal").showModal();
  };
  $("#settings-save").onclick = (e) => {
    e.preventDefault();
    state.settings.apiKey = $("#api-key").value.trim();
    state.settings.model = $("#model-select").value;
    localStorage.setItem("ttp.apiKey", state.settings.apiKey);
    localStorage.setItem("ttp.model", state.settings.model);
    $("#settings-modal").close();
    refresh();
  };
}

init();
