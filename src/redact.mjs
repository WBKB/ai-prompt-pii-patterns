/**
 * Deterministic, reversible placeholder masking for prompts.
 * Pure JavaScript, zero dependencies. Nothing leaves the process.
 */
import { patterns, validateMatch } from "./patterns.mjs";

const PLACEHOLDER_RE = /\[([A-Z][A-Z_]*)_(\d+)\]/g;

function selectPatterns(options) {
  const { only, exclude = [], categories } = options;
  return patterns.filter((p) => {
    if (only && !only.includes(p.id)) return false;
    if (exclude.includes(p.id)) return false;
    if (categories && !categories.includes(p.category)) return false;
    return true;
  });
}

/**
 * Find every non-overlapping entity in `text`.
 * Overlaps are resolved by: earlier start, then higher pattern priority, then longer match.
 * @returns {Array<{ id: string, category: string, label: string, value: string, start: number, end: number, placeholderPrefix: string }>}
 */
export function detectEntities(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const candidates = [];
  for (const def of selectPatterns(options)) {
    const re = new RegExp(def.regex.source, def.regex.flags.includes("g") ? def.regex.flags : def.regex.flags + "g");
    for (const m of text.matchAll(re)) {
      if (m[0].length === 0) continue;
      if (!validateMatch(def, m[0])) continue;
      candidates.push({
        id: def.id,
        category: def.category,
        label: def.label,
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        placeholderPrefix: def.placeholderPrefix,
        priority: def.priority ?? 0,
      });
    }
  }
  candidates.sort(
    (a, b) => a.start - b.start || b.priority - a.priority || (b.end - b.start) - (a.end - a.start),
  );
  const chosen = [];
  let lastEnd = -1;
  for (const c of candidates) {
    if (c.start < lastEnd) continue; // overlaps an already-accepted match
    chosen.push(c);
    lastEnd = c.end;
  }
  return chosen.map(({ priority, ...rest }) => rest);
}

/**
 * Replace detected entities with stable placeholders such as [EMAIL_1].
 * The same value always gets the same placeholder within one call.
 *
 * @param {string} text
 * @param {{ only?: string[], exclude?: string[], categories?: string[], existingMap?: Record<string,string> }} [options]
 *   existingMap lets you continue numbering across several prompts in one conversation.
 * @returns {{ redacted: string, map: Record<string,string>, entities: Array<object>, counts: Record<string, number> }}
 */
export function redactPrompt(text, options = {}) {
  const found = detectEntities(text, options);

  /** placeholder -> original */
  const map = { ...(options.existingMap ?? {}) };
  /** key "PREFIX\u0000value" -> placeholder */
  const byValue = new Map();
  const counters = {};
  for (const [ph, original] of Object.entries(map)) {
    const m = /^\[([A-Z][A-Z_]*)_(\d+)\]$/.exec(ph);
    if (!m) continue;
    counters[m[1]] = Math.max(counters[m[1]] ?? 0, Number(m[2]));
    byValue.set(m[1] + "\u0000" + original, ph);
  }
  // Never reuse a placeholder-looking token that already appears in the input.
  for (const m of text.matchAll(PLACEHOLDER_RE)) {
    counters[m[1]] = Math.max(counters[m[1]] ?? 0, Number(m[2]));
  }

  const entities = [];
  const counts = {};
  let out = "";
  let cursor = 0;
  for (const e of found) {
    const key = e.placeholderPrefix + "\u0000" + e.value;
    let ph = byValue.get(key);
    if (!ph) {
      counters[e.placeholderPrefix] = (counters[e.placeholderPrefix] ?? 0) + 1;
      ph = "[" + e.placeholderPrefix + "_" + counters[e.placeholderPrefix] + "]";
      byValue.set(key, ph);
      map[ph] = e.value;
    }
    out += text.slice(cursor, e.start) + ph;
    cursor = e.end;
    entities.push({ ...e, placeholder: ph });
    counts[e.id] = (counts[e.id] ?? 0) + 1;
  }
  out += text.slice(cursor);
  return { redacted: out, map, entities, counts };
}

/**
 * Put original values back into a model response (or any text) using the map
 * returned by redactPrompt. Unknown placeholders are left untouched.
 * @param {string} text
 * @param {Record<string,string>} map
 * @returns {string}
 */
export function restoreResponse(text, map) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  if (!map || typeof map !== "object") return text;
  // Single pass so a restored value that happens to contain "[EMAIL_2]" is not replaced again.
  return text.replace(PLACEHOLDER_RE, (token) =>
    Object.prototype.hasOwnProperty.call(map, token) ? map[token] : token,
  );
}
