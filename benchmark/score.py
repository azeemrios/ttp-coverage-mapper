"""Score predictions.json against corpus.json ground truth.

Two levels:
  - exact:  predicted technique ID matches ground truth exactly (T1562.008)
  - parent: match at the parent-technique level (T1562.008 ~ T1562.001 ~ T1562)

Reports per-rule hits and aggregate precision/recall/F1 at both levels.
"""

import json
import sys
from pathlib import Path

BASE = Path(__file__).parent
corpus = {r["id"]: r for r in json.loads((BASE / "corpus.json").read_text(encoding="utf-8"))}
pred_file = sys.argv[1] if len(sys.argv) > 1 else "predictions.json"
preds = json.loads((BASE / pred_file).read_text(encoding="utf-8"))
# accept either flat arrays or {primary, secondary} objects
preds = {k: ([v["primary"]] + v.get("secondary", []) if isinstance(v, dict) else v)
         for k, v in preds.items()}

# normalize ground truth through the revoked-id map (vendor tags may
# reference technique ids revoked in the current ATT&CK version)
_rev_file = BASE.parent / "engine" / "revoked_map.json"
REVOKED = json.loads(_rev_file.read_text(encoding="utf-8")) if _rev_file.exists() else {}
for r in corpus.values():
    r["ground_truth_techniques"] = sorted({REVOKED.get(t, t) for t in r["ground_truth_techniques"]})


def parent(t):
    return t.split(".")[0]


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f


totals = {"exact": [0, 0, 0], "parent": [0, 0, 0]}  # tp, fp, fn
rows = []
rules_hit_exact = 0
rules_hit_parent = 0

for rid, rule in corpus.items():
    gt = set(rule["ground_truth_techniques"])
    pr = set(preds.get(rid, []))
    gt_p = {parent(t) for t in gt}
    pr_p = {parent(t) for t in pr}

    e_tp, e_fp, e_fn = len(gt & pr), len(pr - gt), len(gt - pr)
    p_tp, p_fp, p_fn = len(gt_p & pr_p), len(pr_p - gt_p), len(gt_p - pr_p)

    for k, (tp, fp, fn) in (("exact", (e_tp, e_fp, e_fn)), ("parent", (p_tp, p_fp, p_fn))):
        totals[k][0] += tp
        totals[k][1] += fp
        totals[k][2] += fn

    if e_tp:
        rules_hit_exact += 1
    if p_tp:
        rules_hit_parent += 1

    rows.append((rid, sorted(gt), sorted(pr), e_tp > 0, p_tp > 0))

print(f"{'rule':<58} {'ground truth':<28} {'predicted':<34} exact parent")
for rid, gt, pr, eh, ph in rows:
    print(f"{rid[:57]:<58} {','.join(gt):<28} {','.join(pr)[:33]:<34} {'Y' if eh else '.':^5} {'Y' if ph else '.':^6}")

n = len(corpus)
print(f"\nRules with >=1 correct technique  exact: {rules_hit_exact}/{n} ({rules_hit_exact/n:.0%})   parent: {rules_hit_parent}/{n} ({rules_hit_parent/n:.0%})")
for k in ("exact", "parent"):
    p, r, f = prf(*totals[k])
    print(f"{k:>6}: precision {p:.2f}  recall {r:.2f}  F1 {f:.2f}")

# per-language breakdown
print("\nPer language (rules with >=1 parent-level hit):")
for lang in ("SPL", "KQL", "YARA-L"):
    ids = [rid for rid, r in corpus.items() if r["language"] == lang]
    hit = sum(1 for rid, gt, pr, eh, ph in rows if rid in ids and ph)
    print(f"  {lang:<7} {hit}/{len(ids)}")
