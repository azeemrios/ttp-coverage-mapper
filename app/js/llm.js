// LLM layer of the hybrid engine — calls the Anthropic Messages API directly
// from the browser (BYO key). Uses plain JSON prompting (not the newer
// output_config.format structured-outputs feature) for maximum compatibility
// across models and accounts; the response is robustly extracted as JSON.

const API_URL = "https://api.anthropic.com/v1/messages";

// Pull the first balanced JSON object out of arbitrary model text, tolerating
// ```json fences, prose before/after, and trailing commentary.
function extractJson(text) {
  let s = text.trim();
  const fence = s.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fence) s = fence[1].trim();
  const start = s.indexOf("{");
  if (start === -1) throw new Error("no object found");
  let depth = 0, inStr = false, escaped = false;
  for (let i = start; i < s.length; i++) {
    const ch = s[i];
    if (inStr) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inStr = false;
    } else if (ch === '"') inStr = true;
    else if (ch === "{") depth++;
    else if (ch === "}") { depth--; if (depth === 0) return JSON.parse(s.slice(start, i + 1)); }
  }
  throw new Error("unterminated object");
}

async function callClaude(settings, system, userContent, maxTokens = 2048) {
  if (!settings.apiKey) throw new Error("No API key set. Open ⚙ Settings and add your Anthropic API key.");
  let res;
  try {
    res = await fetch(API_URL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": settings.apiKey,
        "anthropic-version": "2023-06-01",
        "anthropic-dangerous-direct-browser-access": "true",
      },
      body: JSON.stringify({
        model: settings.model,
        max_tokens: maxTokens,
        system,
        messages: [{ role: "user", content: userContent }],
      }),
    });
  } catch (e) {
    throw new Error(`Network error reaching the Anthropic API (${e.message}). If you opened the app as a file:// page or a different origin, the browser may block the request — serve it over http.`);
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    const msg = err.error?.message || `API error ${res.status}`;
    if (res.status === 401) throw new Error("Invalid API key (401). Check the key in ⚙ Settings.");
    if (res.status === 403) throw new Error("Access denied (403). Your key may not have access to this model — pick a different model in Settings.");
    if (res.status === 404) throw new Error(`Model not found (404): "${settings.model}". Pick a different model in Settings.`);
    if (res.status === 429) throw new Error("Rate limited (429). Wait a moment and try again.");
    throw new Error(`API error ${res.status}: ${msg}`);
  }
  const data = await res.json();
  if (data.stop_reason === "refusal") throw new Error("The model declined this request.");
  const text = data.content.filter((b) => b.type === "text").map((b) => b.text).join("");
  if (!text.trim()) throw new Error("The model returned an empty response.");
  try {
    return extractJson(text);
  } catch {
    if (data.stop_reason === "max_tokens")
      throw new Error("Response was cut off by the token limit before the JSON finished. Try fewer techniques at once.");
    throw new Error(`Could not parse JSON from the response. First 200 chars: ${text.slice(0, 200)}`);
  }
}

const MAPPING_SYSTEM = `You are a detection engineering expert who maps SIEM detection rules to MITRE ATT&CK techniques.
Analyze ONLY the query logic: what log source, events, fields, and conditions it matches.
The candidate list you receive is a strong prior from a heuristic parser that matched the query's telemetry signals against official ATT&CK data sources — prefer candidates when they fit, but override them when the query clearly maps to a technique not listed.
Use sub-technique IDs (T1059.001) only when the query logic clearly supports that specificity; otherwise use the parent (T1059).
The "primary" is the technique the detection most directly covers. Include 0-3 "secondary" techniques ONLY if the query genuinely detects them too — do not pad. Each rationale is one sentence grounded in specific query content.

Respond with ONLY a JSON object, no prose or markdown fences, in exactly this shape:
{"primary":{"id":"T####","confidence":"high|medium|low","rationale":"one sentence"},"secondary":[{"id":"T####","confidence":"high|medium|low","rationale":"one sentence"}]}`;

export async function mapRule(settings, rule, heuristicResult) {
  const user = [
    `Detection rule (${rule.language}):`,
    "```",
    rule.query.slice(0, 8000),
    "```",
    "",
    `Heuristic signals detected: ${heuristicResult.signals.join(", ") || "none"}`,
    `Platform hints: ${heuristicResult.platforms.join(", ") || "none"}`,
    "",
    "Candidate techniques (ranked by data-source match):",
    ...heuristicResult.candidates.slice(0, 40).map((c) => `${c.id} ${c.name}`),
  ].join("\n");
  return callClaude(settings, MAPPING_SYSTEM, user);
}

const GENERATION_SYSTEM = `You are a detection engineering expert. Write starter detection queries for one or more MITRE ATT&CK techniques.
For EACH technique provided, produce one SPL (Splunk) query and one KQL (Microsoft Sentinel) query; add a YARA-L (Google SecOps) rule when the technique's telemetry is available in Chronicle UDM. Set technique_id on every query to the ATT&CK ID it targets.
Each query must:
- Target the most common log source for the technique (state which one in the notes)
- Be syntactically valid for its language and use realistic field names, but note that index/table/field names need environment-specific tuning
- Favor precision over recall for a starter rule; name known false-positive sources in the notes
These are STARTING POINTS requiring tuning, not production-ready detections — reflect that in the notes. Never invent techniques that were not requested.

Respond with ONLY a JSON object, no prose or markdown fences, in exactly this shape:
{"queries":[{"technique_id":"T####","language":"SPL|KQL|YARA-L","title":"short title","query":"the full query text","notes":"log source + tuning + false positives"}]}`;

// techniques: array of technique objects. Returns { queries: [...] } where each
// query carries technique_id. Works for one technique or many.
export async function generateDetections(settings, techniques) {
  const list = Array.isArray(techniques) ? techniques : [techniques];
  const user = [
    `Write starter detection queries for the following ${list.length} technique(s):`,
    "",
    ...list.map((t) =>
      `- ${t.id} — ${t.name} | tactics: ${t.tactics.join(", ")} | platforms: ${t.platforms.join(", ")} | data sources: ${t.data_sources.join(", ") || "n/a"}\n  ${t.desc}`
    ),
  ].join("\n");
  // budget generously and scale with count to avoid truncation
  const maxTokens = Math.min(16000, 2200 * list.length + 1500);
  return callClaude(settings, GENERATION_SYSTEM, user, maxTokens);
}
