"""Fetch ATT&CK-tagged detection rules from public vendor repos to build
a ground-truth benchmark for TTP-mapping accuracy.

Sources:
  - Splunk ESCU (SPL):      github.com/splunk/security_content  detections/endpoint/*.yml
  - Azure Sentinel (KQL):   github.com/Azure/Azure-Sentinel     Solutions/**/Analytic Rules/*.yaml
  - Chronicle (YARA-L):     github.com/chronicle/detection-rules

Output: benchmark/raw/<source>/<file>  plus benchmark/corpus.json with
{id, source, language, query, ground_truth_techniques, name, description}
"""

import json
import re
import urllib.request
from pathlib import Path

BASE = Path(__file__).parent
RAW = BASE / "raw"
UA = {"User-Agent": "ttp-benchmark-builder"}

N_PER_SOURCE = 12


def gh_api(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req) as r:
        return json.load(r)


def fetch_text(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req) as r:
        return r.read().decode("utf-8", errors="replace")


def save(source, name, text):
    d = RAW / source
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text, encoding="utf-8")


# ---------- minimal YAML field extraction (no external deps) ----------

def yaml_block_scalar(text, key):
    """Extract a top-level 'key: |' block scalar or plain scalar value."""
    m = re.search(rf"^{key}:\s*\|?-?\s*$", text, re.M)
    if m:
        lines = []
        for line in text[m.end():].splitlines()[1:] if False else text[m.end():].lstrip("\n").splitlines():
            if line.strip() == "" or line.startswith((" ", "\t")):
                lines.append(line)
            else:
                break
        # strip common indent
        body = [l for l in lines]
        while body and body[-1].strip() == "":
            body.pop()
        if body:
            indents = [len(l) - len(l.lstrip()) for l in body if l.strip()]
            pad = min(indents) if indents else 0
            return "\n".join(l[pad:] for l in body)
        return ""
    m = re.search(rf"^{key}:\s*(.+)$", text, re.M)
    return m.group(1).strip().strip("'\"") if m else ""


def escu_parse(text):
    query = yaml_block_scalar(text, "search")
    name = yaml_block_scalar(text, "name")
    desc = yaml_block_scalar(text, "description")
    techniques = sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", text.split("mitre_attack_id")[-1][:500]))) if "mitre_attack_id" in text else []
    return name, desc, query, techniques


def sentinel_parse(text):
    query = yaml_block_scalar(text, "query")
    name = yaml_block_scalar(text, "name")
    desc = yaml_block_scalar(text, "description")
    techniques = []
    m = re.search(r"relevantTechniques:\s*\n((?:\s+-\s+\S+\n?)+)", text)
    if m:
        techniques = sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", m.group(1))))
    return name, desc, query, techniques


def yaral_parse(text):
    name_m = re.search(r"^rule\s+(\w+)", text, re.M)
    desc_m = re.search(r'description\s*=\s*"([^"]*)"', text)
    techniques = sorted(set(
        re.findall(r'\bT\d{4}(?:\.\d{3})?\b',
                   " ".join(re.findall(r'mitre[^\n]*"([^"]+)"', text, re.I)))
    ))
    return (name_m.group(1) if name_m else "", desc_m.group(1) if desc_m else "", text, techniques)


corpus = []


def add(source, language, fname, name, desc, query, techniques):
    if not query.strip() or not techniques:
        return False
    corpus.append({
        "id": f"{source}/{fname}",
        "source": source,
        "language": language,
        "name": name,
        "description": desc,
        "query": query,
        "ground_truth_techniques": techniques,
    })
    return True


def fetch_escu():
    listing = gh_api("https://api.github.com/repos/splunk/security_content/contents/detections/endpoint")
    files = [f for f in listing if f["name"].endswith(".yml")]
    # spread across the alphabet for variety
    step = max(1, len(files) // (N_PER_SOURCE * 2))
    count = 0
    for f in files[::step]:
        if count >= N_PER_SOURCE:
            break
        text = fetch_text(f["download_url"])
        name, desc, query, tech = escu_parse(text)
        if add("escu", "SPL", f["name"], name, desc, query, tech):
            save("escu", f["name"], text)
            count += 1
    print(f"ESCU: {count}")


def fetch_sentinel():
    # search API for analytic rule files is unreliable unauthenticated; use a
    # known solution folder with many rules
    candidates = [
        "Solutions/Windows%20Security%20Events/Analytic%20Rules",
        "Solutions/Azure%20Active%20Directory/Analytic%20Rules",
        "Solutions/Network%20Session%20Essentials/Analytic%20Rules",
    ]
    count = 0
    for path in candidates:
        if count >= N_PER_SOURCE:
            break
        try:
            listing = gh_api(f"https://api.github.com/repos/Azure/Azure-Sentinel/contents/{path}")
        except Exception as e:
            print(f"  skip {path}: {e}")
            continue
        for f in listing:
            if count >= N_PER_SOURCE:
                break
            if not f["name"].endswith((".yaml", ".yml")):
                continue
            text = fetch_text(f["download_url"])
            name, desc, query, tech = sentinel_parse(text)
            if add("sentinel", "KQL", f["name"], name, desc, query, tech):
                save("sentinel", f["name"], text)
                count += 1
    print(f"Sentinel: {count}")


def fetch_chronicle():
    count = 0
    try:
        dirs = gh_api("https://api.github.com/repos/chronicle/detection-rules/contents/rules/community")
    except Exception:
        dirs = gh_api("https://api.github.com/repos/chronicle/detection-rules/contents/rules")
    subdirs = [d for d in dirs if d["type"] == "dir"]
    for d in subdirs:
        if count >= N_PER_SOURCE:
            break
        try:
            listing = gh_api(d["url"])
        except Exception:
            continue
        for f in listing:
            if count >= N_PER_SOURCE:
                break
            if f["type"] != "file" or not f["name"].endswith(".yaral"):
                continue
            text = fetch_text(f["download_url"])
            name, desc, query, tech = yaral_parse(text)
            if add("chronicle", "YARA-L", f["name"], name, desc, query, tech):
                save("chronicle", f["name"], text)
                count += 1
    print(f"Chronicle: {count}")


if __name__ == "__main__":
    fetch_escu()
    fetch_sentinel()
    fetch_chronicle()
    (BASE / "corpus.json").write_text(json.dumps(corpus, indent=2), encoding="utf-8")
    print(f"Total corpus: {len(corpus)} rules -> {BASE / 'corpus.json'}")
