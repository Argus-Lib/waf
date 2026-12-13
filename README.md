# waf — Web Application Firewall

> Part of the [Argus](https://github.com/Argus-Lib) security family.

Inspects query strings, bodies, headers, cookies, and paths for OWASP-style
attack patterns (SQLi, XSS, path traversal, RCE, SSRF, CRLF) and blocks by
**anomaly score**. Every language lives in its own directory and passes the same
[`spec/vectors`](spec/vectors) — byte-identical detection across stacks.

Security by design: it is a heuristic filter, **not** a replacement for input
validation or parameterized queries — see [limits](#what-it-does-not-do).

## Layout

```
waf/
├── spec/vectors/        # attack + benign payloads, expected rules/block
├── node/                # TypeScript reference (rules engine, anomaly scoring, Express/Fastify middleware)
├── python/  go/  rust/  php/  ruby/  cpp/   # zero/one-dep ports, all pass vectors
├── java/  zig/          # skeletons (JDK17 / zig)
```

## Node quick start

```ts
import { argusWaf } from "@argus/waf";
app.use(argusWaf({ mode: "enforce", blockThreshold: 20 }));   // Express
await app.register(argusWafFastify, { mode: "enforce" });     // Fastify
```

Start in **monitor** mode to tune against real traffic, then switch to **enforce**.

## Rules (default set)

`SQLI-UNION/STACKED/TAUTOLOGY/COMMENT`, `XSS-SCRIPT/EVENT/JAVASCRIPT-URI/IFRAME`,
`TRAVERSAL-DOTDOT/ENCODED`, `RCE-SHELL/PHP-WRAPPER`, `SSRF-INTERNAL`, `CRLF`.
Each hit scores by severity (low 2 / medium 5 / high 10 / critical 20); total
`>= blockThreshold` blocks. Add custom rules or replace the set.

## Conformance (all languages)

```bash
make conformance     # every installed port replays spec/vectors/waf-v1.json
make gen-vectors     # regenerate vectors from the Node reference
```

Verified ports: **Node · Python · Go · Rust · PHP · Ruby · C++**. Each must match
`expectBlocked` and contain every `expectHit` rule id for every case.

## What it does NOT do

- Not a substitute for safe coding (parameterized SQL, output encoding, path allow-lists).
- Regex heuristics have false positives/negatives — tune per app.
- Multipart file **bytes** aren't inspected (field values only); use a dedicated upload scanner.
- One layer — pair with [`rate-limit`](https://github.com/Argus-Lib/rate-limit/), [`captcha`](https://github.com/Argus-Lib/captcha/), input validation.

## License

Apache-2.0.
