import { DEFAULT_RULES, scoreOf, type Rule } from "./rules/owasp.js";
import {
  DEFAULT_BLOCK_THRESHOLD,
  excerpt,
  type Hit,
  type Inspection,
  type WafOptions,
  type WafResult,
} from "./types.js";

/** Percent-decode repeatedly (attackers double-encode). Never throws. */
export function normalize(value: string): string {
  let current = value;
  for (let i = 0; i < 3; i++) {
    try {
      const next = decodeURIComponent(current.replace(/\+/g, " "));
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  // Drop NUL and other control chars (\x00-\x1f) that regex patterns can miss.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: intentional
  return current.replace(/[\x00-\x1f\x7f]/g, "");
}

export interface Waf {
  inspect(inspections: Inspection[]): WafResult;
  inspectOne(part: string, field: string, value: string): WafResult;
  rules: Rule[];
}

export function createWaf(options: WafOptions = {}): Waf {
  const mode = options.mode ?? "enforce";
  const threshold = options.blockThreshold ?? DEFAULT_BLOCK_THRESHOLD;
  const maxBytes = options.maxFieldBytes ?? 16_384;
  const exempt = new Set((options.exemptFields ?? []).map((f) => f.toLowerCase()));
  const rules = options.replaceRules ?? [...DEFAULT_RULES, ...(options.rules ?? [])];

  const run = (inspections: Inspection[]): WafResult => {
    const hits: Hit[] = [];
    let score = 0;

    for (const ins of inspections) {
      if (exempt.has(ins.field.toLowerCase())) continue;
      let value = ins.value;
      if (typeof value !== "string") value = String(value);
      if (value.length > maxBytes) value = value.slice(0, maxBytes);
      // Test both raw and normalized (decoded) forms.
      const candidates = new Set([value, normalize(value)]);

      for (const rule of rules) {
        for (const candidate of candidates) {
          if (rule.pattern.test(candidate)) {
            const s = scoreOf(rule);
            score += s;
            hits.push({
              ruleId: rule.id,
              message: rule.message,
              severity: rule.severity,
              action: rule.action,
              score: s,
              part: ins.part,
              field: ins.field,
              excerpt: excerpt(value),
            });
            // one hit per rule per field is enough
            break;
          }
        }
      }
    }

    const blocked = mode === "enforce" && score >= threshold;
    return { blocked, anomalyScore: score, hits };
  };

  return {
    rules,
    inspect: run,
    inspectOne: (part, field, value) => run([{ part, field, value }]),
  };
}

/**
 * Cheap helper: does a single string look malicious? Returns the hits.
 * Useful for scanning headers/cookies without full request objects.
 */
export function scanString(value: string, options: WafOptions = {}): WafResult {
  return createWaf(options).inspectOne("string", "", value);
}

