# Architecture & Data Flow

Diagrams for **TTP Coverage Mapper**. All diagrams are [Mermaid](https://mermaid.js.org/) and render automatically on GitHub. Edit them inline — no image files to regenerate.

- [1. System context](#1-system-context-dfd-level-0)
- [2. Component architecture](#2-component-architecture)
- [3. Hybrid mapping pipeline (data flow)](#3-hybrid-mapping-pipeline-data-flow-level-1)
- [4. Sequence — map a detection rule](#4-sequence--map-a-detection-rule)
- [5. Sequence — generate starter detections](#5-sequence--generate-starter-detections)
- [6. Sequence — import spreadsheet & export](#6-sequence--import-a-spreadsheet--export-coverage)
- [7. Deployment](#7-deployment)
- [8. Offline catalog build](#8-offline-catalog-build)

---

## 1. System context (DFD level 0)

The whole product from the outside: one user, one optional external API, one bundled data set. There is **no project-operated backend** — queries go directly from the user's browser (or CLI) to the Anthropic API, and only when a key is set.

```mermaid
flowchart LR
    user([Detection engineer / SOC analyst])
    subgraph product[TTP Coverage Mapper]
        direction TB
        appc[Browser app]
        clic[Batch CLI]
    end
    api[(Anthropic<br/>Messages API)]
    catalog[[MITRE ATT&CK<br/>technique catalog]]

    user -->|"rules, queries, files,<br/>confirm / reject clicks"| product
    product -->|"coverage matrix, reports,<br/>enriched Excel, generated detections"| user
    product -->|"query + candidate techniques"| api
    api -->|"technique mappings /<br/>starter detections (JSON)"| product
    catalog -->|"techniques, tactics,<br/>data sources"| product
```

---

## 2. Component architecture

Two front ends over one shared engine and one shared catalog. The browser app is plain ES modules (no framework, no build step); the CLI is Python. Heuristic logic and the ATT&CK catalog are kept in parity across both.

```mermaid
flowchart TB
    subgraph browser["Browser app — app/ (static assets)"]
        direction TB
        html[index.html<br/>UI shell]
        ctrl["app.js<br/>controller + state"]
        parser["parser.js<br/>detect format, extract query + tags"]
        heur["heuristics.js<br/>signals → ranked candidates"]
        llm["llm.js<br/>Anthropic API calls + JSON extract"]
        matrix["matrix.js<br/>render + coverage highlight"]
        excel["excel.js<br/>Excel import + exports"]
        vendor["vendor/xlsx<br/>(SheetJS, vendored)"]

        html --> ctrl
        ctrl --> parser & heur & llm & matrix & excel
        excel --> vendor
    end

    subgraph data["Shared catalog"]
        tj[["techniques.json"]]
        rm[["revoked_map.json"]]
    end

    subgraph cli["Python CLI — engine/"]
        direction TB
        mr["map_rules.py<br/>load · analyze · export"]
        ph["heuristics.py<br/>(parity with heuristics.js)"]
        ba["build_attack.py<br/>catalog builder"]
        mr --> ph
    end

    api[(Anthropic API)]

    heur -. reads .-> tj
    ph -. reads .-> tj
    ctrl -. reads .-> rm
    mr -. reads .-> rm
    llm --> api
    mr --> api
    ba -->|generates| tj & rm
```

---

## 3. Hybrid mapping pipeline (data flow, level 1)

How one rule becomes coverage. The heuristic layer narrows ~700 techniques to a data-source-matched shortlist **before** the LLM reasons — improving precision and grounding the model.

```mermaid
flowchart LR
    A["Raw rule / query text"] --> B{{"Parser<br/>detect format"}}
    B --> C["query · language · existing tags"]
    C --> D{{"Heuristic layer"}}
    D --> E["telemetry signals<br/>+ ranked candidate techniques"]
    C --> F{{"Revocation map<br/>normalize tag IDs"}}

    E --> G{Key set?}
    G -- yes --> H{{"LLM layer<br/>pick primary + secondary"}}
    G -- no --> I["top-3 candidates<br/>(low confidence)"]

    F --> J["existing tags → confirmed mappings"]
    H --> K["suggested mappings<br/>+ rationale + confidence"]
    I --> K

    J --> L[["Coverage map<br/>technique → {confirmed, suggested, rules}"]]
    K --> M{{"Human review<br/>confirm / reject"}}
    M --> L

    L --> N1["ATT&CK matrix"]
    L --> N2["Enriched Excel"]
    L --> N3["Navigator layer"]
    L --> N4["HTML report / CSV"]
```

**Data-source scoring** (the heuristic core): each technique scores `Σ 6/√freq(component)` over the ATT&CK data components its query touches — an inverse-frequency weight so a rare, discriminative component (e.g. *Kernel Module Load*) outweighs a ubiquitous one (*Process Creation*) — plus a technique-name lexical bonus and a platform-agreement adjustment.

---

## 4. Sequence — map a detection rule

```mermaid
sequenceDiagram
    actor U as User
    participant C as app.js (controller)
    participant P as parser.js
    participant H as heuristics.js
    participant L as llm.js
    participant API as Anthropic API
    participant M as matrix.js

    U->>C: paste rule / upload file
    C->>P: parseRuleText(text)
    P-->>C: {name, language, query, existingTags}
    C->>H: rankCandidates(query)
    H-->>C: {signals, platforms, candidates[45]}
    alt API key present
        C->>L: mapRule(rule, heuristics)
        L->>API: POST /v1/messages (query + candidates)
        API-->>L: JSON {primary, secondary[]}
        L-->>C: mappings (suggested)
    else no key
        C->>C: top-3 candidates as low-confidence
    end
    C->>C: merge existing tags as confirmed
    C->>M: applyCoverage(coverageMap)
    M-->>U: matrix highlights (green / amber)
    U->>C: ✓ confirm / ✕ reject
    C->>M: re-apply coverage
```

---

## 5. Sequence — generate starter detections

```mermaid
sequenceDiagram
    actor U as User
    participant C as app.js
    participant L as llm.js
    participant API as Anthropic API

    U->>C: Select mode → pick technique(s) → Generate
    C->>L: generateDetections(techniques[])
    Note over L: max_tokens = min(16000, 2200·n + 1500)
    L->>API: POST /v1/messages (technique specs)
    API-->>L: text (may include json fences / prose)
    L->>L: extractJson() — brace-match balanced object
    L-->>C: {queries:[{technique_id, language, query, notes}]}
    C-->>U: SPL + KQL (+ YARA-L) grouped by technique,<br/>with copy buttons and tuning notes
```

---

## 6. Sequence — import a spreadsheet & export coverage

```mermaid
sequenceDiagram
    actor U as User
    participant C as app.js
    participant X as excel.js
    participant S as SheetJS (vendored)
    participant Eng as heuristic + LLM pipeline

    U->>C: upload .xlsx / .csv
    C->>X: parseWorkbook(file)
    X->>S: read workbook
    S-->>X: rows + headers
    X->>X: guessColumns(headers)
    X-->>C: column guesses
    C-->>U: column-mapping dialog
    U->>C: confirm columns → Import
    C->>X: rowsToRules(rows, cols)
    X-->>C: rule objects (empty-query rows skipped)
    loop each rule
        C->>Eng: analyze
        Eng-->>C: mappings
    end
    U->>C: ⬇ Download → Excel
    C->>X: buildWorkbook(rules, coverage)
    X->>S: write Rules + Mappings + Summary sheets
    S-->>U: coverage.xlsx
```

---

## 7. Deployment

```mermaid
flowchart LR
    subgraph gh["GitHub"]
        repo[(Repository<br/>app/ · engine/ · docs/)]
        act["GitHub Actions<br/>deploy-pages.yml"]
        pages["GitHub Pages<br/>(serves app/)"]
        repo --> act --> pages
    end

    subgraph local["Self-host / local"]
        static["Any static file server<br/>python -m http.server"]
    end

    subgraph term["Automation"]
        cliRun["python engine/map_rules.py"]
    end

    browser([User's browser]) --> pages
    browser --> static
    pages -. HTTPS, BYO key .-> api[(Anthropic API)]
    static -. HTTPS, BYO key .-> api
    cliRun -. HTTPS, ANTHROPIC_API_KEY .-> api
```

The app is pure static assets: GitHub Pages, any file server, or `file`-free local hosting all work identically. Nothing but the optional Anthropic call ever leaves the user's machine.

---

## 8. Offline catalog build

Run only by a maintainer when refreshing to a new ATT&CK release. The 50 MB STIX bundle is git-ignored; only the compact derived JSON is committed.

```mermaid
flowchart LR
    stix[("enterprise-attack.json<br/>(ATT&CK STIX, 50 MB, git-ignored)")]
    build{{"build_attack.py"}}
    tj[["techniques.json"]]
    rm[["revoked_map.json"]]
    appdata[["app/data/ copies"]]

    stix --> build
    build -->|"attack-pattern → detection-strategy →<br/>analytic → data component"| tj
    build -->|"revoked-by relationships"| rm
    tj --> appdata
    rm --> appdata
```
