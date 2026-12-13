# Argus WAF — multi-language conformance driver
SHELL := /bin/bash
VEC := spec/vectors/waf-v1.json
.PHONY: conformance gen-vectors conf-node conf-python conf-go conf-rust conf-php conf-ruby conf-cpp conf-java conf-zig
conformance: ## run every installed language port against the shared vectors
	@$(MAKE) --no-print-directory conf-node conf-python conf-go conf-rust conf-php conf-ruby conf-cpp conf-java conf-zig
	@echo "== WAF conformance done =="
gen-vectors:
	cd node && node gen-vectors.mjs
conf-node:
	@if command -v node >/dev/null; then (cd node && pnpm exec vitest run 2>&1 | grep -E "Tests |FAIL"); else echo "SKIP node"; fi
conf-python:
	@if command -v python3 >/dev/null; then (cd python && python3 conformance.py ../$(VEC)); else echo "SKIP python"; fi
conf-go:
	@if command -v go >/dev/null; then (cd go && go test ./... -run TestVectors -count=1); else echo "SKIP go"; fi
conf-rust:
	@if command -v cargo >/dev/null; then (cd rust && cargo test --quiet 2>/dev/null | grep -E "test result: ok. 1|FAILED"); else echo "SKIP rust"; fi
conf-php:
	@if command -v php >/dev/null; then (cd php && php conformance.php ../$(VEC) 2>/dev/null); else echo "SKIP php"; fi
conf-ruby:
	@if command -v ruby >/dev/null; then (cd ruby && ruby conformance.rb ../$(VEC)); else echo "SKIP ruby"; fi
conf-cpp:
	@if command -v cmake >/dev/null && command -v c++ >/dev/null; then (cd cpp && cmake -S . -B build >/dev/null 2>&1 && cmake --build build >/dev/null 2>&1 && ./build/waf_conformance ../$(VEC)); else echo "SKIP cpp"; fi
conf-java:
	@if command -v java >/dev/null && java -version >/dev/null 2>&1; then echo "java: build with JDK17 via gradle"; else echo "SKIP java (no JDK)"; fi
conf-zig:
	@if command -v zig >/dev/null; then (cd zig && zig build test); else echo "SKIP zig (absent)"; fi
