// ATT&CK enterprise matrix renderer with coverage highlighting.

export const TACTICS = [
  ["reconnaissance", "Reconnaissance"],
  ["resource-development", "Resource Development"],
  ["initial-access", "Initial Access"],
  ["execution", "Execution"],
  ["persistence", "Persistence"],
  ["privilege-escalation", "Privilege Escalation"],
  ["defense-evasion", "Defense Evasion"],
  ["credential-access", "Credential Access"],
  ["discovery", "Discovery"],
  ["lateral-movement", "Lateral Movement"],
  ["collection", "Collection"],
  ["command-and-control", "Command and Control"],
  ["exfiltration", "Exfiltration"],
  ["impact", "Impact"],
];

export class Matrix {
  constructor(techniques, container, onSelect) {
    this.techniques = techniques;
    this.byId = Object.fromEntries(techniques.map((t) => [t.id, t]));
    this.container = container;
    this.onSelect = onSelect;
    this.subsOf = {};
    for (const t of techniques) {
      if (t.id.includes(".")) {
        const parent = t.id.split(".")[0];
        (this.subsOf[parent] ||= []).push(t);
      }
    }
    this.cells = {}; // technique id -> element
  }

  render() {
    this.container.innerHTML = "";
    for (const [slug, label] of TACTICS) {
      const col = document.createElement("div");
      col.className = "tactic-col";
      const parents = this.techniques
        .filter((t) => !t.id.includes(".") && t.tactics.includes(slug))
        .sort((a, b) => a.name.localeCompare(b.name));
      col.innerHTML = `<div class="tactic-head">${label}<span class="tactic-count">${parents.length}</span></div>`;
      for (const t of parents) {
        const cell = document.createElement("div");
        cell.className = "tech-cell";
        cell.dataset.id = t.id;
        const subCount = (this.subsOf[t.id] || []).length;
        cell.innerHTML = `<span class="tech-name">${t.name}</span><span class="tech-meta">${t.id}${subCount ? ` · ${subCount} sub` : ""}</span>`;
        cell.addEventListener("click", () => this.onSelect(t.id, slug));
        // one cell element per (technique, tactic) — index by composite key
        (this.cells[t.id] ||= []).push(cell);
        col.appendChild(cell);
      }
      this.container.appendChild(col);
    }
  }

  applySelection(selectedSet) {
    for (const [tid, els] of Object.entries(this.cells)) {
      const on = selectedSet.has(tid);
      for (const el of els) el.classList.toggle("selected", on);
    }
  }

  // coverage: Map techniqueId -> {confirmed: count, suggested: count}
  applyCoverage(coverage) {
    for (const els of Object.values(this.cells)) {
      for (const el of els) el.classList.remove("covered", "suggested");
      for (const el of els) el.querySelector(".badge")?.remove();
    }
    // roll sub-technique coverage up to the parent cell
    const rollup = {};
    for (const [tid, c] of coverage) {
      const parent = tid.split(".")[0];
      const r = (rollup[parent] ||= { confirmed: 0, suggested: 0 });
      r.confirmed += c.confirmed;
      r.suggested += c.suggested;
    }
    for (const [parent, r] of Object.entries(rollup)) {
      const els = this.cells[parent];
      if (!els) continue;
      for (const el of els) {
        if (r.confirmed) el.classList.add("covered");
        else if (r.suggested) el.classList.add("suggested");
        const total = r.confirmed + r.suggested;
        if (total) {
          const b = document.createElement("span");
          b.className = "badge";
          b.textContent = total;
          el.appendChild(b);
        }
      }
    }
  }
}
