import type { Rule } from "./rules/owasp.js";

export interface Inspection {
  /** Which request part was inspected (query, body, header, path, cookie). */
  part: string;
  /** The field name within that part. */
  field: string;
  /** Raw value. */
  value: string;
}

export interface Hit {
  ruleId: string;
  message: string;
  severity: Rule["severity"];
  action: Rule["action"];
  score: number;
  part: string;
  field: string;
  /** A short, redacted excerpt of the offending value. */
  excerpt: string;
}

export type WafMode = "enforce" | "monitor";

export interface WafOptions {
  /** enforce: block on threshold; monitor: never block, only report. */
  mode?: WafMode;
  /** Anomaly score at/above which the request is blocked (enforce mode). */
  blockThreshold?: number;
  /** Extra rules merged with the defaults. */
  rules?: Rule[];
  /** Replace the default rule set entirely. */
  replaceRules?: Rule[];
  /** Fields to skip (e.g. password fields). */
  exemptFields?: string[];
  /** Body fields larger than this are truncated before scanning (bytes). */
  maxFieldBytes?: number;
}

export interface WafResult {
  blocked: boolean;
  anomalyScore: number;
  hits: Hit[];
}

export const DEFAULT_BLOCK_THRESHOLD = 20;

export function excerpt(value: string, n = 60): string {
  const flat = value.replace(/[\r\n\t]+/g, " ");
  return flat.length <= n ? flat : `${flat.slice(0, n)}…`;
}
