"""Replay spec/vectors/waf-v1.json against the Python WAF."""
import json
import sys
from argus_waf import Waf

v = json.load(open(sys.argv[1]))
waf = Waf(mode="enforce", block_threshold=v["blockThreshold"])
fails = 0
for case in v["cases"]:
    r = waf.inspect(case["payload"])
    # blocked flag must match
    if r.blocked != case["expectBlocked"]:
        print(f"  FAIL blocked: {case['name']} got {r.blocked} want {case['expectBlocked']}")
        fails += 1
    # every expected rule id must be present
    for rid in case["expectHit"]:
        if rid not in r.hits:
            print(f"  FAIL rule: {case['name']} missing {rid} (got {r.hits})")
            fails += 1
    # benign must stay below threshold / not block
    if not case["expectBlocked"] and r.blocked:
        print(f"  FAIL false-positive: {case['name']}")
        fails += 1
print("WAF (python): all cases passed" if fails == 0 else f"WAF (python): {fails} failures")
sys.exit(0 if fails == 0 else 1)
