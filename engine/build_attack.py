"""Extract a compact technique catalog from the MITRE ATT&CK STIX bundle.

Output: engine/techniques.json — list of
{id, name, tactics, platforms, data_sources, desc}
Used by both the mapping engine (candidate generation) and later the
matrix UI.
"""

import json
import re
from pathlib import Path

BASE = Path(__file__).parent
bundle = json.loads((BASE / "enterprise-attack.json").read_text(encoding="utf-8"))
objs = {o["id"]: o for o in bundle["objects"] if "id" in o}

# ATT&CK v18: data sources live on analytics referenced by detection
# strategies, which link to techniques via 'detects' relationships.
# Build technique_stix_id -> {component names} and {log source names}.
comp_of = {}   # stix id -> component label, e.g. "Process Creation"
for o in bundle["objects"]:
    if o.get("type") == "x-mitre-data-component":
        comp_of[o["id"]] = o["name"]

tech_components = {}
tech_logsources = {}
for rel in bundle["objects"]:
    if rel.get("type") != "relationship" or rel.get("relationship_type") != "detects":
        continue
    strat = objs.get(rel["source_ref"])
    tid = rel["target_ref"]
    if not strat:
        continue
    for aref in strat.get("x_mitre_analytic_refs", []):
        analytic = objs.get(aref)
        if not analytic:
            continue
        for ls in analytic.get("x_mitre_log_source_references", []):
            tech_components.setdefault(tid, set()).add(
                comp_of.get(ls.get("x_mitre_data_component_ref", ""), "?"))
            if ls.get("name"):
                tech_logsources.setdefault(tid, set()).add(ls["name"])

techniques = []
for obj in bundle["objects"]:
    if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
        continue
    ext = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
    if not ext:
        continue
    desc = obj.get("description", "")
    # first sentence, cleaned of markdown/citations
    desc = re.sub(r"\(Citation:[^)]*\)", "", desc)
    first = desc.strip().split(". ")[0][:300]
    techniques.append({
        "id": ext["external_id"],
        "name": obj["name"],
        "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
        "platforms": obj.get("x_mitre_platforms", []),
        "data_sources": sorted(tech_components.get(obj["id"], set())),
        "log_sources": sorted(tech_logsources.get(obj["id"], set())),
        "desc": first,
    })

techniques.sort(key=lambda t: t["id"])
out = BASE / "techniques.json"
out.write_text(json.dumps(techniques, indent=1), encoding="utf-8")

# revoked technique id -> replacement id (ATT&CK consolidates/renames over
# versions; user rule sets tagged against old versions need this to resolve)
def ext_id(o):
    ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
    return ext["external_id"] if ext else None

revoked_map = {}
for rel in bundle["objects"]:
    if rel.get("type") == "relationship" and rel.get("relationship_type") == "revoked-by":
        src, dst = objs.get(rel["source_ref"]), objs.get(rel["target_ref"])
        if src and dst and src.get("type") == "attack-pattern" and dst.get("type") == "attack-pattern":
            a, b_ = ext_id(src), ext_id(dst)
            if a and b_:
                revoked_map[a] = b_
(BASE / "revoked_map.json").write_text(json.dumps(revoked_map, indent=1, sort_keys=True), encoding="utf-8")
print(f"{len(revoked_map)} revoked-id mappings -> revoked_map.json")

all_ds = sorted({ds for t in techniques for ds in t["data_sources"]})
print(f"{len(techniques)} techniques -> {out}")
print(f"{len(all_ds)} distinct data sources")
(BASE / "data_sources.txt").write_text("\n".join(all_ds), encoding="utf-8")
