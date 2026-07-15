#!/usr/bin/env python3
"""Batch TTP mapper — map a directory / CSV / Excel of SIEM detection rules to
MITRE ATT&CK techniques and export enriched results.

Hybrid engine identical in spirit to the web app:
  1. heuristic layer (heuristics.rank_candidates) extracts query signals and
     ranks candidate techniques by ATT&CK data-source match
  2. LLM layer (Anthropic Messages API, optional) picks primary + secondary
     techniques from the candidates, with a rationale

Examples
--------
  # heuristic-only, whole folder of rule files -> CSV
  python map_rules.py rules/ --no-llm -o coverage.csv

  # hybrid (needs ANTHROPIC_API_KEY), Excel in, enriched Excel + Navigator layer out
  python map_rules.py detections.xlsx --query-col "Detection Query" \
      --name-col "Use Case Name" --out coverage.xlsx --navigator layer.json

  # single query on the command line
  python map_rules.py --query 'index=win EventCode=4688 Image=*\\schtasks.exe*'
"""

import argparse
import csv
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

import heuristics  # noqa: E402  (local module; brings in techniques.json)

BASE = Path(__file__).parent
BY_ID = {t["id"]: t for t in heuristics.TECHNIQUES}
REVOKED = json.loads((BASE / "revoked_map.json").read_text(encoding="utf-8")) if (BASE / "revoked_map.json").exists() else {}

API_URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-opus-4-8"


def norm(tid):
    return REVOKED.get(tid, tid)


# --------------------------------------------------------------------------- parsing
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def _block_scalar(text, key):
    m = re.search(rf"^{key}:\s*\|?-?[ \t]*$", text, re.M)
    if m:
        body = []
        for line in text[m.end():].lstrip("\n").splitlines():
            if line.strip() == "" or line[:1] in (" ", "\t"):
                body.append(line)
            else:
                break
        while body and not body[-1].strip():
            body.pop()
        indents = [len(l) - len(l.lstrip()) for l in body if l.strip()]
        pad = min(indents) if indents else 0
        return "\n".join(l[pad:] for l in body)
    m = re.search(rf"^{key}:\s*(.+)$", text, re.M)
    return m.group(1).strip().strip("'\"") if m else ""


def parse_rule_text(text, filename=""):
    """Detect format and extract {name, language, query, existing_tags}."""
    text = text.lstrip("﻿")
    low = filename.lower()

    if low.endswith(".yaral") or re.search(r"^\s*rule\s+\w+\s*\{", text, re.M):
        name = (re.search(r"^\s*rule\s+(\w+)", text, re.M) or [None, filename])[1]
        mitre = " ".join(re.findall(r'mitre[^\n]*"[^"]+"', text, re.I))
        return dict(name=name or "yaral_rule", language="YARA-L", query=text,
                    existing_tags=sorted(set(TECH_RE.findall(mitre))))

    if re.search(r"^query:\s*\|", text, re.M) or "relevantTechniques:" in text:
        tags = (re.search(r"relevantTechniques:\s*\n((?:\s+-\s+\S+\n?)+)", text) or [None, ""])[1]
        return dict(name=_block_scalar(text, "name") or filename or "sentinel_rule",
                    language="KQL", query=_block_scalar(text, "query") or text,
                    existing_tags=sorted(set(TECH_RE.findall(tags))))

    if re.search(r"^search:\s", text, re.M):
        seg = text[text.find("mitre_attack_id"):text.find("mitre_attack_id") + 500] if "mitre_attack_id" in text else ""
        return dict(name=_block_scalar(text, "name") or filename or "splunk_rule",
                    language="SPL", query=_block_scalar(text, "search") or text,
                    existing_tags=sorted(set(TECH_RE.findall(seg))))

    if re.search(r"^detection:\s*$", text, re.M) and re.search(r"^logsource:\s*$", text, re.M):
        tags = (re.search(r"tags:\s*\n((?:\s+-\s+\S+\n?)+)", text) or [None, ""])[1]
        tags = re.sub(r"attack\.t(\d{4})", r"T\1", tags, flags=re.I)
        return dict(name=_block_scalar(text, "title") or filename or "sigma_rule",
                    language="Sigma", query=text, existing_tags=sorted(set(TECH_RE.findall(tags))))

    lang = "unknown"
    if re.search(r"\bindex\s*=|\bsourcetype\s*=|EventCode\s*=|\|\s*(stats|tstats|eval|rex)\b", text):
        lang = "SPL"
    elif re.search(r"\|\s*(summarize|project|extend|where)\b|\b(SecurityEvent|DeviceProcessEvents|SigninLogs)\b", text):
        lang = "KQL"
    elif re.search(r"\$\w+\.metadata\.", text):
        lang = "YARA-L"
    first = text.strip().split("\n")[0][:60]
    return dict(name=filename or first or "pasted_rule", language=lang,
                query=text.strip(), existing_tags=[])


# --------------------------------------------------------------------------- loading
RULE_EXTS = {".yml", ".yaml", ".yaral", ".spl", ".kql", ".txt", ".conf", ".sigma"}


def load_from_path(path, cols):
    p = Path(path)
    if p.is_dir():
        rules = []
        for f in sorted(p.rglob("*")):
            if f.suffix.lower() in RULE_EXTS and f.is_file():
                rules.append(parse_rule_text(f.read_text(encoding="utf-8", errors="replace"), f.name))
        return rules
    if p.suffix.lower() in (".csv",):
        return load_tabular(list(csv.DictReader(p.open(encoding="utf-8-sig"))), cols)
    if p.suffix.lower() in (".xlsx", ".xls"):
        import openpyxl
        wb = openpyxl.load_workbook(p, read_only=True, data_only=True)
        ws = wb.active
        rows_iter = ws.iter_rows(values_only=True)
        headers = [str(h) if h is not None else "" for h in next(rows_iter)]
        rows = [dict(zip(headers, r)) for r in rows_iter]
        return load_tabular(rows, cols)
    # single rule file of any other extension
    return [parse_rule_text(p.read_text(encoding="utf-8", errors="replace"), p.name)]


def _guess_col(headers, patterns):
    for h in headers:
        norm_h = re.sub(r"[_\s-]", "", h.lower())
        if any(p in norm_h for p in patterns):
            return h
    return None


def load_tabular(rows, cols):
    if not rows:
        return []
    headers = list(rows[0].keys())
    qcol = cols.get("query") or _guess_col(headers, ["query", "search", "spl", "kql", "logic", "rule", "syntax"])
    ncol = cols.get("name") or _guess_col(headers, ["rulename", "name", "title", "usecase", "detection"])
    tcol = cols.get("tags") or _guess_col(headers, ["mitre", "technique", "ttp", "attack"])
    if not qcol:
        sys.exit(f"Could not find a query column. Available columns: {headers}\nUse --query-col to name it.")
    out = []
    for row in rows:
        q = str(row.get(qcol) or "").strip()
        if not q:
            continue
        parsed = parse_rule_text(q)
        parsed["name"] = str(row.get(ncol) or "").strip() or parsed["name"]
        if tcol:
            parsed["existing_tags"] = sorted(set(TECH_RE.findall(str(row.get(tcol) or ""))))
        out.append(parsed)
    return out


# --------------------------------------------------------------------------- LLM layer
MAPPING_SYSTEM = (
    "You are a detection engineering expert who maps SIEM detection rules to MITRE ATT&CK techniques. "
    "Analyze ONLY the query logic. The candidate list is a strong prior from a heuristic parser — prefer "
    "candidates that fit, but override them when the query clearly maps to a technique not listed. Use "
    "sub-technique IDs only when the logic clearly supports that specificity; otherwise the parent. Include "
    "0-3 secondary techniques ONLY if the query genuinely detects them.\n\n"
    'Respond with ONLY a JSON object, no prose or fences, in this shape:\n'
    '{"primary":{"id":"T####","confidence":"high|medium|low","rationale":"one sentence"},'
    '"secondary":[{"id":"T####","confidence":"high|medium|low","rationale":"one sentence"}]}'
)


def _extract_json(text):
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", text, re.I)
    if m:
        text = m.group(1)
    start = text.find("{")
    depth = 0
    in_str = esc = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return json.loads(text[start:i + 1])
    raise ValueError("no JSON object found")


def llm_map(api_key, model, rule, heur):
    signals, platforms, candidates = heur
    user = (
        f"Detection rule ({rule['language']}):\n```\n{rule['query'][:8000]}\n```\n\n"
        f"Heuristic signals: {', '.join(signals) or 'none'}\n"
        f"Platform hints: {', '.join(platforms) or 'none'}\n\n"
        "Candidate techniques (ranked by data-source match):\n"
        + "\n".join(f"{c['id']} {c['name']}" for c in candidates[:40])
    )
    body = json.dumps({
        "model": model, "max_tokens": 1024, "system": MAPPING_SYSTEM,
        "messages": [{"role": "user", "content": user}],
    }).encode()
    req = urllib.request.Request(API_URL, data=body, headers={
        "content-type": "application/json",
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
    })
    with urllib.request.urlopen(req) as r:
        data = json.load(r)
    if data.get("stop_reason") == "refusal":
        raise RuntimeError("model declined the request")
    text = "".join(b["text"] for b in data["content"] if b["type"] == "text")
    return _extract_json(text)


# --------------------------------------------------------------------------- mapping
def analyze(rules, api_key, model, use_llm):
    for i, rule in enumerate(rules, 1):
        heur = heuristics.rank_candidates(rule["query"])
        rule["signals"] = heur[0]
        mappings = []
        seen = set()
        for t in rule["existing_tags"]:
            t = norm(t)
            if t in BY_ID and t not in seen:
                seen.add(t)
                mappings.append(dict(tech=t, source="existing", confidence="high",
                                     rationale="Tagged in the imported rule metadata.", status="confirmed"))
        if use_llm:
            try:
                res = llm_map(api_key, model, rule, heur)
                for m, primary in [(res["primary"], True)] + [(s, False) for s in res.get("secondary", [])]:
                    t = norm(m["id"])
                    if t in BY_ID and t not in seen:
                        seen.add(t)
                        mappings.append(dict(tech=t, source="llm", confidence=m.get("confidence", "medium"),
                                             rationale=m.get("rationale", ""), status="suggested", primary=primary))
            except Exception as e:  # noqa: BLE001 — surface, continue
                rule["error"] = str(e)
        else:
            for c in heur[2][:3]:
                if c["id"] not in seen:
                    seen.add(c["id"])
                    mappings.append(dict(tech=c["id"], source="heuristic", confidence="low",
                                         rationale=f"Heuristic data-source match (score {c['score']}).", status="suggested"))
        rule["mappings"] = mappings
        tag = f"[{i}/{len(rules)}]"
        techs = ", ".join(m["tech"] for m in mappings) or "no techniques"
        err = f"  ERROR: {rule['error']}" if rule.get("error") else ""
        print(f"{tag} {rule['name'][:48]:<48} -> {techs}{err}", file=sys.stderr)
    return rules


# --------------------------------------------------------------------------- output
def tactics_label(slug):
    return slug.replace("-", " ").title()


def write_csv(rules, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["rule_name", "language", "technique_id", "technique_name", "tactics", "status", "confidence", "source", "rationale"])
        for r in rules:
            for m in r["mappings"]:
                t = BY_ID.get(m["tech"], {})
                w.writerow([r["name"], r["language"], m["tech"], t.get("name", ""),
                            "; ".join(tactics_label(x) for x in t.get("tactics", [])),
                            m["status"], m["confidence"], m["source"], m["rationale"]])


def write_json(rules, path):
    Path(path).write_text(json.dumps(rules, indent=2), encoding="utf-8")


def write_xlsx(rules, path):
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Rules"
    ws.append(["Rule Name", "Language", "Techniques Covered", "Technique Names", "Confirmed", "Suggested", "Query"])
    for r in rules:
        ms = [m for m in r["mappings"] if m["status"] != "rejected"]
        ws.append([r["name"], r["language"],
                   "; ".join(m["tech"] for m in ms),
                   "; ".join(BY_ID.get(m["tech"], {}).get("name", "") for m in ms),
                   "; ".join(m["tech"] for m in ms if m["status"] == "confirmed"),
                   "; ".join(m["tech"] for m in ms if m["status"] == "suggested"),
                   r["query"]])
    ws2 = wb.create_sheet("Mappings")
    ws2.append(["Rule Name", "Language", "Technique ID", "Technique Name", "Tactics", "Status", "Confidence", "Source", "Rationale"])
    for r in rules:
        for m in r["mappings"]:
            t = BY_ID.get(m["tech"], {})
            ws2.append([r["name"], r["language"], m["tech"], t.get("name", ""),
                        "; ".join(tactics_label(x) for x in t.get("tactics", [])),
                        m["status"], m["confidence"], m["source"], m["rationale"]])
    wb.save(path)


def write_navigator(rules, path):
    cov = {}
    for r in rules:
        for m in r["mappings"]:
            if m["status"] == "rejected":
                continue
            c = cov.setdefault(m["tech"], {"confirmed": 0, "rules": []})
            if m["status"] == "confirmed":
                c["confirmed"] += 1
            c["rules"].append(r["name"])
    layer = {
        "name": "Detection coverage", "domain": "enterprise-attack",
        "versions": {"attack": "18", "navigator": "5.1.0", "layer": "4.5"},
        "description": "Generated by TTP Coverage Mapper (map_rules.py)",
        "techniques": [{
            "techniqueID": tid, "score": 2 if c["confirmed"] else 1,
            "color": "#2e7d32" if c["confirmed"] else "#f9a825",
            "comment": "; ".join(sorted(set(c["rules"]))), "enabled": True,
        } for tid, c in cov.items()],
        "gradient": {"colors": ["#f9a825", "#2e7d32"], "minValue": 1, "maxValue": 2},
    }
    Path(path).write_text(json.dumps(layer, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------- cli
def main():
    ap = argparse.ArgumentParser(description="Map SIEM detection rules to MITRE ATT&CK techniques.")
    ap.add_argument("input", nargs="?", help="a rule file, a directory of rules, or a .csv/.xlsx inventory")
    ap.add_argument("--query", help="map a single query given on the command line")
    ap.add_argument("--no-llm", action="store_true", help="heuristic-only (no API key needed)")
    ap.add_argument("--model", default=DEFAULT_MODEL, help=f"Anthropic model (default {DEFAULT_MODEL})")
    ap.add_argument("--api-key", default=os.environ.get("ANTHROPIC_API_KEY"), help="Anthropic API key (or set ANTHROPIC_API_KEY)")
    ap.add_argument("-o", "--out", help="output file; extension picks the format (.csv/.xlsx/.json)")
    ap.add_argument("--navigator", help="also write an ATT&CK Navigator layer JSON to this path")
    ap.add_argument("--query-col", help="column holding the query (tabular input)")
    ap.add_argument("--name-col", help="column holding the rule name (tabular input)")
    ap.add_argument("--tags-col", help="column holding existing MITRE tags (tabular input)")
    args = ap.parse_args()

    cols = {"query": args.query_col, "name": args.name_col, "tags": args.tags_col}
    if args.query:
        rules = [parse_rule_text(args.query)]
    elif args.input:
        rules = load_from_path(args.input, cols)
    else:
        ap.error("provide an input path or --query")

    if not rules:
        sys.exit("No rules found in the input.")

    use_llm = not args.no_llm
    if use_llm and not args.api_key:
        print("No API key found — falling back to heuristic-only mode. "
              "Set ANTHROPIC_API_KEY or pass --no-llm to silence this.", file=sys.stderr)
        use_llm = False

    print(f"Analyzing {len(rules)} rule(s) — {'hybrid (heuristic + LLM)' if use_llm else 'heuristic-only'}...", file=sys.stderr)
    analyze(rules, args.api_key, args.model, use_llm)

    if args.out:
        ext = Path(args.out).suffix.lower()
        {".csv": write_csv, ".xlsx": write_xlsx, ".json": write_json}.get(ext, write_csv)(rules, args.out)
        print(f"Wrote {args.out}", file=sys.stderr)
    else:
        json.dump(rules, sys.stdout, indent=2)
        print(file=sys.stdout)

    if args.navigator:
        write_navigator(rules, args.navigator)
        print(f"Wrote Navigator layer {args.navigator}", file=sys.stderr)

    covered = {norm(m["tech"]) for r in rules for m in r["mappings"] if m["status"] != "rejected"}
    print(f"\nDone. {len(rules)} rules → {len(covered)} distinct techniques.", file=sys.stderr)


if __name__ == "__main__":
    main()
