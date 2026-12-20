.PHONY: check-fast check-deep check-release check-boundary vendor fmt clippy test

CARGO_FLAGS := --locked $(if $(wildcard vendor),--offline,)

check-fast:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets $(CARGO_FLAGS) -- -D warnings
	cargo test --workspace --lib --tests $(CARGO_FLAGS) -- --skip slow_
	$(MAKE) check-boundary

check-deep: check-fast
	PROPTEST_CASES=256 cargo test --workspace --all-targets $(CARGO_FLAGS)

check-release: check-deep
	cargo build --release --workspace $(CARGO_FLAGS)

check-boundary:
	@echo "Checking crate graph, rusqlite, env, and privilege boundaries..."
	@bash -euo pipefail -c '\
	  TREE=$$(cargo tree -p cz-core $(CARGO_FLAGS)); \
	  if echo "$$TREE" | grep -E "(^|[^[:alnum:]_-])(tokio|reqwest|hyper|axum|cz-coding|cz-daemon|cz-mcp|cz-cli)([^[:alnum:]_-]|$$)" >/dev/null; then \
	    echo "Forbidden dependency found in cz-core (ENG-01)!"; exit 1; \
	  fi; \
	  FORBIDDEN="(^|[^[:alnum:]_-])(cz-embed|ureq|reqwest|hyper|tokio|ort|onnxruntime|candle(-[[:alnum:]_-]+)?|tch)([^[:alnum:]_-]|$$)"; \
	  if echo "$$TREE" | grep -E "$$FORBIDDEN" >/dev/null; then \
	    echo "Forbidden sidecar, vector, ML, or HTTP dependency in cz-core (ENG-01)!"; exit 1; \
	  fi; \
	  CODING_TREE=$$(cargo tree -p cz-coding -e normal $(CARGO_FLAGS)); \
	  if echo "$$CODING_TREE" | grep -E "$$FORBIDDEN" >/dev/null; then \
	    echo "Forbidden sidecar, vector, ML, or HTTP dependency in cz-coding (ENG-01)!"; exit 1; \
	  fi; \
	  MCP_TREE=$$(cargo tree -p cz-mcp -e normal $(CARGO_FLAGS)); \
	  if echo "$$MCP_TREE" | grep -E "$$FORBIDDEN" >/dev/null; then \
	    echo "Forbidden sidecar, vector, ML, or HTTP dependency in cz-mcp (ENG-01)!"; exit 1; \
	  fi; \
	  for crate in cz-coding cz-mcp cz-cli; do \
	    DIRECT=$$(cargo tree -p "$$crate" --depth 1 $(CARGO_FLAGS)); \
	    if echo "$$DIRECT" | grep -E "(^|[^[:alnum:]_-])rusqlite([^[:alnum:]_-]|$$)" >/dev/null; then \
	      echo "Forbidden direct rusqlite dependency in $$crate (ENG-01)!"; exit 1; \
	    fi; \
	  done; \
	  if grep -rn "" crates/cz-mcp/src | sed "s|//.*||" | grep -E "(^|[^[:alnum:]_])HumanApproval([^[:alnum:]_]|$$)" >/dev/null; then \
	    echo "Forbidden HumanApproval reference in cz-mcp/src (MCP-02)!"; exit 1; \
	  fi; \
	  if grep -rnE --exclude=tests.rs "(^|[^[:alnum:]_])HumanApproval([^[:alnum:]_]|$$)" crates/cz-coding/src; then \
	    echo "Forbidden HumanApproval reference outside cz-coding test modules (ADR-0008)!"; exit 1; \
	  fi; \
	  if grep -rn "" crates/cz-coding crates/cz-mcp crates/cz-cli | sed "s|//.*||" | grep -E "(^|[^[:alnum:]_])rusqlite([^[:alnum:]_]|$$)" >/dev/null; then \
	    echo "Forbidden rusqlite reference outside cz-core and cz-embed (ENG-01)!"; exit 1; \
	  fi; \
	  if grep -rnF "store.db" crates/cz-embed/src; then \
	    echo "Forbidden Kernel database reference in cz-embed/src (ENG-01)!"; exit 1; \
	  fi; \
	  if grep -rn "" crates/cz-core/src crates/cz-coding/src | sed "s|//.*||" | grep -E "env::var(_os)?[[:space:]]*\(" >/dev/null; then \
	    echo "Forbidden env::var call inside cz-core/src or cz-coding/src (ENG-02)!"; exit 1; \
	  fi; \
	  if grep -rnE "<(mem|cozilla|memkernel|debrief)-recall|L0 TOC|anti_pattern" crates/cz-core/src; then \
	    echo "Forbidden coding marker or kind in cz-core/src (PRV-07)!"; exit 1; \
	  fi; \
	  if command -v ast-grep >/dev/null 2>&1; then \
	    ast-grep scan --error; \
	  elif command -v sg >/dev/null 2>&1 && sg --version 2>/dev/null | grep -qi "ast-grep"; then \
	    sg scan --error; \
	  else \
	    echo "note: ast-grep binary not installed locally (enforced in CI via .github/workflows/ci.yml)"; \
	  fi'
	@echo "All boundaries OK."

vendor:
	cargo vendor vendor
	cp .cargo/config.offline.toml .cargo/config.toml

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets $(CARGO_FLAGS) -- -D warnings

test:
	cargo test --workspace --lib --tests $(CARGO_FLAGS)
