# 🛡 TTP Coverage Mapper

**Paste any SIEM detection rule → see which MITRE ATT&CK techniques it covers → visualize your coverage → generate starter detections for the gaps.**

Most coverage tools only work with pre‑tagged content (Splunk ESCU, DeTT&CT declared data sources, Sigma rules that already carry `attack.` tags). TTP Coverage Mapper is built for the opposite: the pile of **untagged, custom, cross‑vendor queries** that real SOCs actually run. It infers technique coverage straight from raw query logic — Splunk SPL, Microsoft Sentinel KQL, Google SecOps YARA‑L, Sigma, or a bare query — with no metadata required.

🌐 **Live app:** https://crashlockpr.github.io/ttp-coverage-mapper/
🧭 **Architecture & data‑flow diagrams:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

---

## Features

- **Any SIEM, just the query.** Auto‑detects SPL, KQL, YARA‑L, Sigma, or a bare query — no vendor export format required.
- **Hybrid mapping engine.** A deterministic heuristic layer (query signals → ATT&CK data sources → ranked candidates) constrains an LLM layer that picks the technique(s) each rule covers, with a one‑sentence rationale.
- **Human‑in‑the‑loop review.** Every suggested mapping has ✓ confirm / ✕ reject. The matrix shows **confirmed** (green) vs **suggested/unreviewed** (amber) coverage — so you never over‑claim to an auditor.
- **Full ATT&CK Enterprise matrix** (v18, 14 tactics, ~700 techniques) with live coverage highlighting and sub‑technique roll‑up.
- **Multi‑select → generate.** Select one or many uncovered techniques on the matrix and generate starter SPL + KQL (+ YARA‑L) detections to close the gaps.
- **Excel in, enriched Excel out.** Import your rule inventory spreadsheet; export a workbook where every rule lists the TTPs it covers, plus a per‑mapping detail sheet and a coverage summary.
- **Reports & exports.** ATT&CK Navigator layer (JSON), printable HTML coverage report, and a mappings CSV.
- **Privacy‑first.** The web app runs entirely in your browser. Your API key lives only in `localStorage`; detection queries go **directly** from your browser to the Anthropic API — never to any third‑party server. Fully self‑hostable.
- **Batch CLI** for automating the whole thing over a directory or spreadsheet of rules.

---

## Quick start — web app

No build step. Serve the `app/` folder over HTTP (ES modules and `fetch` don't work from `file://`):

```bash
cd app
python -m http.server 8317
# open http://localhost:8317
```

Then click **⚙ Settings**, paste your [Anthropic API key](https://console.anthropic.com/), and pick a model. Without a key the app still runs in heuristic‑only mode (lower precision).

Or just use the hosted version: **https://crashlockpr.github.io/ttp-coverage-mapper/**

---

## Quick start — batch CLI

```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...        # Windows PowerShell: $env:ANTHROPIC_API_KEY="sk-ant-..."

# A whole folder of rule files → enriched CSV + Navigator layer
python engine/map_rules.py rules/ -o coverage.csv --navigator layer.json

# An Excel inventory → enriched Excel workbook (auto-detects columns)
python engine/map_rules.py detections.xlsx --out coverage.xlsx

# Heuristic-only, no API key required
python engine/map_rules.py rules/ --no-llm -o coverage.csv

# A single query
python engine/map_rules.py --query 'index=win EventCode=4688 Image=*\schtasks.exe* CommandLine=*/create*'
```

`--query-col`, `--name-col`, `--tags-col` override column auto‑detection for CSV/Excel input. Output format follows the `-o` extension (`.csv`, `.xlsx`, `.json`).

---

## How it works

```mermaid
flowchart LR
    A["Raw rule / query"] --> B{{"Parser<br/>detect SPL·KQL·YARA-L·Sigma"}}
    B --> C["query · language · existing tags"]
    C --> D{{"Heuristic layer<br/>signals → ATT&CK data sources<br/>→ ranked candidates"}}
    D --> G{Key set?}
    G -- yes --> H{{"LLM layer<br/>pick primary + secondary<br/>with rationale"}}
    G -- no --> I["top candidates<br/>(low confidence)"]
    H --> M{{"Human review<br/>confirm / reject"}}
    I --> M
    C -. existing tags .-> M
    M --> L[["Coverage"]]
    L --> O["matrix · Excel · Navigator layer · HTML report · CSV"]
```

The heuristic layer narrows ~700 techniques to a shortlist whose official ATT&CK **data sources** match the telemetry the query touches (process creation, registry, cloud audit logs, …). The LLM reasons only over that shortlist plus the query, which improves precision and keeps it honest. Full architecture, data‑flow, and sequence diagrams: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

### Benchmark

Measured on 36 blind rules pulled from public ESCU / Azure Sentinel / Chronicle repos (vendor ATT&CK tags stripped, then scored against them). Harness: [`benchmark/score.py`](benchmark/score.py).

| Engine | Rules with ≥1 correct technique (parent‑level) | Precision | Recall |
|---|---|---|---|
| LLM‑only baseline | 64% | 0.46 | 0.59 |
| **Hybrid (heuristic + LLM)** | **69%** | **0.53** | **0.64** |

Caveat: public rules may appear in model training data, so treat these as an optimistic ceiling; real‑world accuracy on private custom rules is lower. The confirm/reject loop exists precisely because no automated mapper should be trusted blind.

---

## Repository layout

```
app/            Static browser app (no build step) — deployed to GitHub Pages
  index.html    UI shell
  js/           engine + UI modules (heuristics, parser, llm, matrix, excel, app)
  data/         ATT&CK technique catalog + revoked-ID map (consumed by the app)
  vendor/       SheetJS (vendored locally, no CDN)
engine/         Python engine
  heuristics.py Heuristic candidate ranking (shared logic, Python)
  map_rules.py  Batch CLI
  build_attack.py  Rebuild techniques.json / revoked_map.json from the ATT&CK STIX bundle
benchmark/      Accuracy benchmark corpus + scoring harness
docs/           Architecture & data-flow diagrams
```

---

## Rebuilding the ATT&CK catalog

The technique catalog is committed (`engine/techniques.json`, `app/data/`). To refresh it against a newer ATT&CK release:

```bash
curl -L -o engine/enterprise-attack.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
python engine/build_attack.py
cp engine/techniques.json engine/revoked_map.json app/data/
```

The 50 MB STIX bundle is git‑ignored; only the compact derived JSON is committed.

---

## Tips & troubleshooting

- **Get the best accuracy:** use an API key (hybrid mode) with **Claude Opus 4.8**, then **confirm/reject** every suggestion — confirmed (green) coverage is what your reports and Navigator layer should be judged on.
- **Generated detections are drafts.** Index/table/field names must be tuned per environment; test before deploying.

| Symptom | Cause | Fix |
|---|---|---|
| `Invalid API key (401)` | Wrong/expired key | Re‑enter it in ⚙ Settings |
| `Access denied (403)` / `Model not found (404)` | Key can't use that model | Pick another model in Settings |
| `Rate limited (429)` | Too many requests | Wait; map fewer rules at once |
| `Network error … file:// … CORS` | App opened as a `file://` page | Serve over HTTP (`python -m http.server`) |
| `Response was cut off … token limit` | Generating for too many techniques | Select fewer techniques |
| Mappings all amber / look broad | Running heuristic‑only (no key) | Add an API key, then review and confirm |

## Contributing

Issues and PRs welcome. Good first contributions: additional heuristic signal patterns ([`engine/heuristics.py`](engine/heuristics.py) / [`app/js/heuristics.js`](app/js/heuristics.js) — keep them in sync), more query‑dialect parsers, and expanding the benchmark corpus.

## License

[MIT](LICENSE). ATT&CK® content is © The MITRE Corporation, redistributed under the [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
