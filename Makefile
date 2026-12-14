SHELL := /bin/zsh
CARGO := cargo
CARGO_FLAGS ?= --offline -j 1
BIN := target/release/quietframe
TSC := $(shell command -v tsc 2>/dev/null || echo /Users/aneeshkrishna/.local/share/dev-toolkit/npm/bin/tsc)
NODE := node
PYTHON := python3
DOT := dot

.PHONY: all bootstrap doctor build test demo demo-shared-video bench acceptance verify neg-controls e2e package docs loc-audit lint-docs release clean

all: build

bootstrap:
	@echo "Checking required toolchains..."
	@$(CARGO) --version
	@rustc --version
	@$(PYTHON) --version
	@$(NODE) --version
	@test -x "$(TSC)" || (echo "TypeScript compiler tsc not found" && exit 1)
	@command -v $(DOT) >/dev/null || (echo "Graphviz dot not found" && exit 1)
	@echo "Bootstrap checks complete."

doctor: build
	@$(BIN) doctor

build:
	@$(CARGO) build --workspace --release $(CARGO_FLAGS)
	@if [ -f web/tsconfig.json ]; then "$(TSC)" -p web/tsconfig.json; fi
	@if [ -f extensions/shared/tsconfig.json ]; then \
		"$(TSC)" -p extensions/shared/tsconfig.json; \
		cp extensions/shared/dist/cosmetic_content.js extensions/chromium/cosmetic_content.js; \
		cp extensions/shared/dist/ui_shared.js extensions/chromium/ui_shared.js; \
		cp extensions/shared/*.html extensions/chromium/; \
		cp extensions/shared/dist/cosmetic_content.js extensions/firefox/cosmetic_content.js; \
		cp extensions/shared/dist/ui_shared.js extensions/firefox/ui_shared.js; \
		cp extensions/shared/*.html extensions/firefox/; \
	fi

test:
	@$(CARGO) test --workspace $(CARGO_FLAGS)

demo: build
	@echo "Starting Quietframe Lab and Policy Console on http://127.0.0.1:8790 ..."
	@$(BIN) serve --host 127.0.0.1 --port 8790

demo-shared-video: build
	@$(BIN) demo-shared-video --out-dir evidence/shared_video_demo

bench: build
	@$(BIN) bench --out evidence/bench_report.json

acceptance: build
	@$(BIN) acceptance --out-dir evidence/acceptance_bundle

verify: build
	@$(BIN) verify --bundle evidence/acceptance_bundle --out evidence/verification_report.json

neg-controls: build
	@$(BIN) neg-controls --bundle evidence/acceptance_bundle --out evidence/neg_controls_report.json

package: build
	@$(BIN) package --out-dir dist_pkg

e2e: build package
	@NODE_PATH=/Users/aneeshkrishna/.local/share/dev-toolkit/npm/lib/node_modules $(NODE) scripts/e2e_browsers.mjs

docs:
	@$(PYTHON) scripts/render_diagrams.py
	@$(PYTHON) scripts/lint_docs.py

lint-docs:
	@$(PYTHON) scripts/lint_docs.py

loc-audit:
	@$(PYTHON) scripts/loc_audit.py

release: test verify neg-controls docs
	@echo "Quietframe release gates verified."

clean:
	@$(CARGO) clean
	@rm -rf web/dist extensions/*/dist dist_pkg
