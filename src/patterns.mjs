/**
 * Pattern catalog loader, compiled regexes and checksum validators.
 * Pattern definitions live in ../data/patterns.json so they can be reused
 * from any language or tool.
 */
import { readFileSync } from "node:fs";

const catalogUrl = new URL("../data/patterns.json", import.meta.url);

/** @typedef {{ id: string, category: "pii"|"secret"|"network", label: string, pattern: string, flags: string, placeholderPrefix: string, priority: number, validator?: string, validatorNote?: string, notes: string }} PatternDefinition */

/** Raw catalog as stored in data/patterns.json (plain, serialisable objects). */
export const patternCatalog = Object.freeze(
  JSON.parse(readFileSync(catalogUrl, "utf8")).map((p) => Object.freeze(p)),
);

/** Catalog with a compiled RegExp attached to each entry. */
export const patterns = Object.freeze(
  patternCatalog.map((p) => Object.freeze({ ...p, regex: new RegExp(p.pattern, p.flags) })),
);

/** Look up one pattern definition by id. */
export function getPattern(id) {
  return patterns.find((p) => p.id === id);
}

/**
 * Luhn (mod 10) checksum. Accepts digits with spaces or dashes.
 * @param {string} value
 * @returns {boolean}
 */
export function luhnCheck(value) {
  const digits = String(value).replace(/[ -]/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false; // all-identical runs (e.g. 0000...) are not card numbers
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** IBAN lengths by country code (ISO 13616 registry, common subset). */
export const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29,
  BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, EG: 29,
  ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28,
  HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20,
  LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27, MD: 24, ME: 22,
  MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15, PK: 24, PL: 28, PS: 29, PT: 25,
  QA: 29, RO: 24, RS: 22, SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27,
  ST: 25, SV: 28, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
});

/**
 * IBAN validation: country length check + ISO 7064 mod-97-10 checksum.
 * @param {string} value
 * @returns {boolean}
 */
export function ibanCheck(value) {
  const iban = String(value).replace(/ /g, "");
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(iban)) return false;
  const expected = IBAN_LENGTHS[iban.slice(0, 2)];
  if (!expected || iban.length !== expected) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const piece = code >= 65 ? String(code - 55) : ch; // A=10 ... Z=35
    for (const digit of piece) remainder = (remainder * 10 + (digit.charCodeAt(0) - 48)) % 97;
  }
  return remainder === 1;
}

/** Values that follow a secret label but are clearly not secrets themselves. */
function looksLikePlaceholderValue(value) {
  if (/^(?:\$\{?|<|\{\{|%|\[)/.test(value)) return true; // ${ENV}, <your-key>, {{var}}, %VAR%, [SECRET_1]
  if (/^\*+$/.test(value) || /^(?:x{4,}|X{4,})$/.test(value)) return true;
  if (/^(?:null|none|undefined|true|false|changeme|example|placeholder|redacted|your[_-].*)$/i.test(value)) return true;
  return false;
}

const VALIDATORS = {
  luhn: luhnCheck,
  iban: ibanCheck,
  secret_value: (v) => !looksLikePlaceholderValue(v),
};

/**
 * Returns true when a candidate match should be kept.
 * @param {PatternDefinition} def
 * @param {string} match
 */
export function validateMatch(def, match) {
  const name = def.validator ?? (def.id === "generic_secret_assignment" ? "secret_value" : null);
  if (!name) return true;
  return VALIDATORS[name](match);
}
