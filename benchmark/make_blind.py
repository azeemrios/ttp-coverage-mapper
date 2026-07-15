"""Build the blind evaluation set from corpus.json.

Strips anything that leaks the answer: MITRE meta lines in YARA-L,
T#### technique IDs in comments, and rule names/descriptions (the real
product's worst case is a bare pasted query).
"""

import json
import re
from pathlib import Path

BASE = Path(__file__).parent
corpus = json.loads((BASE / "corpus.json").read_text(encoding="utf-8"))

blind = []
for r in corpus:
    q = r["query"]
    lines = []
    for line in q.splitlines():
        # drop lines that name mitre or contain technique/tactic annotations
        if re.search(r"mitre|tactic|technique", line, re.I) and re.search(r'=\s*"|T\d{4}', line):
            continue
        # scrub inline technique ids anywhere else (comments etc.)
        line = re.sub(r"\bT\d{4}(?:\.\d{3})?\b", "TXXXX", line)
        lines.append(line)
    blind.append({
        "id": r["id"],
        "language": r["language"],
        "query": "\n".join(lines),
    })

out = BASE / "blind_set.json"
out.write_text(json.dumps(blind, indent=2), encoding="utf-8")
leaks = sum(1 for b in blind if re.search(r"\bT\d{4}\b", b["query"]))
print(f"{len(blind)} blind rules -> {out}; remaining T#### leaks: {leaks}")
