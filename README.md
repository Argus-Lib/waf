# @argus/waf — Web Application Firewall

> Part of the [Argus](../README.md) security family. Open, self-hostable, server-side request inspection.

Inspects query strings, bodies, headers, cookies, and paths for OWASP-style
attack patterns (SQLi, XSS, path traversal, RCE, SSRF, CRLF) and blocks by
**anomaly score**. Security by design: it is a heuristic filter, not a
replacement for input validation or parameterized queries — see [limits](#what-it-does-not-do).

## Install

```ts
import { argusWaf } from "@argus/waf";

// Express / Connect / raw http
app.use(argusWaf({ mode: "enforce", blockThreshold: 20 }));
```

```ts
// Fastify
import { argusWafFastify } from "@argus/waf";
await app.register(argusWafFastify, { mode: "enforce" });
```

```ts
// Anywhere: inspect manually
import { inspectRequest } from "@argus/waf";
const r = inspectRequest({ method, url, query, body, headers });
if (r.blocked) return deny(r);
```

## How it works

1. **Extract** every string field from query/body/headers/cookies/path (`extractInspections`).
2. **Normalize** each value — repeated percent-decoding + control-char stripping, so double-encoded payloads still match.
3. **Match** against the rule set (`src/rules/owasp.ts`). Each hit contributes a score by severity.
4. **Decide**: sum the anomaly score; `>= blockThreshold` → blocked (in `enforce` mode). `monitor` mode only reports.

Default rules (id · severity · action):

| ID | Catches | Sev |
|---|---|---|
| `SQLI-UNION` | `union ... select` | critical |
| `SQLI-STACKED` | `; DROP/INSERT/...` | critical |
| `SQLI-TAUTOLOGY` | `or 1=1` | high |
| `SQLI-COMMENT` | SQL comments | medium (log) |
| `XSS-SCRIPT` | `<script>` | critical |
| `XSS-EVENT` | `onerror=` etc. | high |
| `XSS-JAVASCRIPT-URI` | `javascript:` | high |
| `XSS-IFRAME` | `iframe` / `document.write` | medium (log) |
| `TRAVERSAL-DOTDOT` | `../../`, `/etc/passwd` | critical |
| `TRAVERSAL-ENCODED` | `%2e%2e%2f` | high |
| `RCE-SHELL` | `| sh`, `$(...)`, backticks | high |
| `RCE-PHP-WRAPPER` | `php://`, `data://` | high |
| `SSRF-INTERNAL` | `localhost`, `127.0.0.1`, `169.254.169.254` | high (log) |
| `CRLF` | `%0d%0a` | medium |

## Customization

```ts
argusWaf({
  mode: "enforce",
  blockThreshold: 25,
  exemptFields: ["password", "bio"],       // never scan these
  rules: [                                  // merge extra rules
    { id: "CUSTOM-1", message: "block 'eval'", severity: "high", action: "block", pattern: /\beval\(/i },
  ],
  onResult: (r) => log.warn({ score: r.anomalyScore, rules: r.hits.map(h => h.ruleId) }),
});
```

## What it does NOT do

- **It is not a substitute for safe coding.** Always use parameterized queries, output encoding, and an allow-list for file paths. The WAF catches *known-shape* attacks; it cannot understand your business logic.
- **RegEx heuristics have false positives/negatives.** Start in `monitor` mode, tune thresholds and exemptions against real traffic, then enforce.
- **It does not inspect multipart file bytes** (only field values). Use a dedicated upload scanner for binaries.
- **It is one layer.** Combine with [`rate-limit`](../rate-limit/), [`captcha`](../captcha/), and proper input validation.

## Development

```bash
pnpm install
pnpm test        # 24 tests: attack payloads, benign traffic, scoring, normalization
pnpm build
```

## License

Apache-2.0.
