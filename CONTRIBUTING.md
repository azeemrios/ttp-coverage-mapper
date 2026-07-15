# Contributing to TTP Coverage Mapper

Thanks for your interest! Contributions of all kinds are welcome — bug reports, heuristic patterns, parsers, benchmark rules, and docs.

## Getting started

```bash
git clone https://github.com/crashlockpr/ttp-coverage-mapper.git
cd ttp-coverage-mapper

# Web app — no build step
cd app && python -m http.server 8317   # open http://localhost:8317

# CLI
pip install -r requirements.txt
python engine/map_rules.py --query 'index=win EventCode=4688' --no-llm
```

## High‑value contributions

1. **Heuristic signal patterns** — the mapping quality lives in the `SIGNALS` tables. If a common telemetry pattern (an EventCode, a table name, a cloud API method) isn't recognized, add it.
   ⚠️ The table exists twice and **must be kept in sync**: [`app/js/heuristics.js`](app/js/heuristics.js) and [`engine/heuristics.py`](engine/heuristics.py).
2. **Query‑dialect parsers** — support for more rule formats in [`app/js/parser.js`](app/js/parser.js) + `parse_rule_text()` in [`engine/map_rules.py`](engine/map_rules.py) (same sync rule).
3. **Benchmark rules** — add publicly‑licensed, ATT&CK‑tagged rules to the benchmark corpus so accuracy claims get stronger. See [`benchmark/`](benchmark/).
4. **Bug reports** — include the rule/query that misbehaved (redact anything sensitive!) and, for API errors, the exact error message the app showed.

## Before you open a PR

- Keep JS and Python heuristic/parser logic in parity when you touch either.
- Run the benchmark if you changed the engine: `python benchmark/score.py <predictions file>` — include before/after numbers in the PR description.
- Test the app manually: paste a rule, confirm a mapping, export the Excel and Navigator layer.
- No new external dependencies in the web app (everything must be vendored/same‑origin), and keep the CLI on the standard library + `openpyxl`.
- Never commit API keys, customer detection content, or the 50 MB `enterprise-attack.json` (it's git‑ignored; rebuild it with `engine/build_attack.py`).

## Updating the ATT&CK catalog

```bash
curl -L -o engine/enterprise-attack.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
python engine/build_attack.py
cp engine/techniques.json engine/revoked_map.json app/data/
```

Please submit catalog refreshes as their own PR (they're large, mechanical diffs).

## Code style

Match what's there: vanilla ES modules (no framework, no build step) in the app; PEP 8‑ish Python with no heavy dependencies in the engine. Small, focused PRs review fastest.
