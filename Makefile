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
	  TREE=$$(cargo tree -p dk-core $(CARGO_FLAGS)); \
	  if echo "$$TREE" | grep -Eq "(^|[^[:alnum:]_-])(tokio|reqwest|hyper|axum|dk-daemon|dk-mcp|dk-cli)([^[:alnum:]_-]|$$)"; then \
	    echo "Forbidden dependency found in dk-core (ENG-01)!"; exit 1; \
	  fi; \
	  for crate in dk-mcp dk-cli; do \
	    DIRECT=$$(cargo tree -p "$$crate" --depth 1 $(CARGO_FLAGS)); \
	    if echo "$$DIRECT" | grep -Eq "(^|[^[:alnum:]_-])rusqlite([^[:alnum:]_-]|$$)"; then \
	      echo "Forbidden direct rusqlite dependency in $$crate (ENG-01)!"; exit 1; \
	    fi; \
	  done; \
	  if grep -rn "" crates/dk-mcp/src | sed "s|//.*||" | grep -Eq "(^|[^[:alnum:]_])HumanApproval([^[:alnum:]_]|$$)"; then \
	    echo "Forbidden HumanApproval reference in dk-mcp/src (MCP-02)!"; exit 1; \
	  fi; \
	  if grep -rn "" crates/dk-mcp crates/dk-cli | sed "s|//.*||" | grep -Eq "(^|[^[:alnum:]_])rusqlite([^[:alnum:]_]|$$)"; then \
	    echo "Forbidden rusqlite reference outside dk-core (ENG-01)!"; exit 1; \
	  fi; \
	  if grep -rn "" crates/dk-core/src | sed "s|//.*||" | grep -Eq "env::var(_os)?[[:space:]]*\("; then \
	    echo "Forbidden env::var call inside dk-core/src (ENG-02)!"; exit 1; \
	  fi; \
	  if command -v ast-grep >/dev/null 2>&1; then \
	    ast-grep scan --error; \
	  elif command -v sg >/dev/null 2>&1; then \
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
