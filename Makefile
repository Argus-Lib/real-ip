# Argus real-ip — multi-language conformance driver
SHELL := /bin/bash
JSON := spec/vectors/realip-v1.json

.PHONY: all conformance gen-vectors \
        conf-node conf-python conf-go conf-rust conf-php conf-cpp conf-java conf-lua

all: conformance

gen-vectors:
	cd node && pnpm build && node gen-vectors.mjs

conformance:
	@$(MAKE) --no-print-directory conf-node conf-python conf-go conf-rust conf-php conf-cpp conf-java conf-lua
	@echo "== real-ip conformance done =="

conf-node:
	@if command -v node >/dev/null; then (cd node && pnpm exec vitest run 2>&1 | grep -E "Tests |FAIL"); else echo "SKIP node"; fi

conf-python:
	@if command -v python3 >/dev/null; then (cd python && python3 conformance.py ../$(JSON)); else echo "SKIP python"; fi

conf-go:
	@if command -v go >/dev/null; then (cd go && go test ./... -run TestVectors -count=1); else echo "SKIP go"; fi

conf-rust:
	@if command -v cargo >/dev/null; then (cd rust && cargo test --quiet 2>/dev/null | grep -E "test result: ok|FAILED"); else echo "SKIP rust"; fi

conf-php:
	@if command -v php >/dev/null; then (cd php && php conformance.php ../$(JSON) 2>/dev/null); else echo "SKIP php"; fi

conf-cpp:
	@if command -v cmake >/dev/null && command -v c++ >/dev/null; then (cd cpp && cmake -S . -B build >/dev/null 2>&1 && cmake --build build >/dev/null 2>&1 && ./build/argus_realip_conformance ../$(JSON)); else echo "SKIP cpp"; fi

conf-java:
	@if command -v java >/dev/null && java -version >/dev/null 2>&1; then (cd java && javac -d out src/main/java/dev/argus/realip/*.java src/test/java/dev/argus/realip/*.java 2>/dev/null && java -cp out dev.argus.realip.Conformance ../$(JSON)); else echo "SKIP java (no JDK runtime)"; fi

conf-lua:
	@if command -v lua >/dev/null; then (cd lua && lua conformance.lua ../$(JSON)); elif command -v lua5.4 >/dev/null; then (cd lua && lua5.4 conformance.lua ../$(JSON)); else echo "SKIP lua (no runtime)"; fi
