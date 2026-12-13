// Minimal demo: an Express-style handler protected by the Argus WAF.
// Run: node examples/express.mjs   (no deps; uses node:http)
import http from "node:http";
import { inspectRequest } from "../dist/index.js";

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const query = Object.fromEntries(url.searchParams.entries());
  const result = inspectRequest({ method: req.method, url: req.url, query, headers: req.headers });

  if (result.blocked) {
    res.writeHead(403, { "content-type": "application/json" });
    res.end(JSON.stringify({ blocked: true, score: result.anomalyScore, rules: result.hits.map((h) => h.ruleId) }));
    return;
  }
  res.writeHead(200, { "content-type": "text/plain" });
  res.end("OK — request passed the WAF\n");
});

server.listen(8090, () => console.log("WAF demo on http://localhost:8090\n" +
  "  try:  curl 'localhost:8090/?q=hello'            -> OK\n" +
  "  try:  curl 'localhost:8090/?q=%3Cscript%3E'     -> 403"));
