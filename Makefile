# Itterasshai dev tasks
PY ?= python3
PNPM ?= pnpm

.PHONY: dev install doctor prereqs run test test-unit test-integration test-ui e2e check fixtures tokens ui ui-dev

# Fresh clone → working `itterasshai` command:  make dev
# (checks prerequisites, builds the UI, installs the command (editable: this checkout is what runs),
#  builds the test programs, then runs `itterasshai doctor`)
dev: prereqs install fixtures doctor
	@echo
	@echo "Ready. Try:  itterasshai tests/fixtures/calls     (Ctrl+K inside the UI lists everything)"

install: ui
	@if command -v uv >/dev/null; then uv tool install --editable --reinstall . ; \
	elif command -v pipx >/dev/null; then pipx install --editable --force . ; \
	else $(PY) -m pip install --user --editable . ; fi
	@command -v itterasshai >/dev/null || echo "note: add the tool bin directory to PATH (uv: ~/.local/bin)"

doctor:
	@$(PY) -m itterasshai doctor

prereqs:
	@ok=1; \
	$(PY) -c 'import sys; sys.exit(sys.version_info < (3, 12))' || { echo "need Python 3.12+ ($(PY))"; ok=0; }; \
	command -v node >/dev/null || { echo "need Node.js 20+ (to build the UI)"; ok=0; }; \
	command -v $(PNPM) >/dev/null || { echo "need pnpm: corepack enable pnpm   (or npm i -g pnpm)"; ok=0; }; \
	command -v pwndbg >/dev/null || command -v gdb >/dev/null || { echo "need pwndbg (https://pwndbg.re)"; ok=0; }; \
	command -v gcc >/dev/null || command -v cc >/dev/null || { echo "need a C compiler (test programs, your own types)"; ok=0; }; \
	[ $$ok = 1 ] || { echo "missing prerequisites (above)"; exit 1; }

# Debug a binary with the GUI:  make run BIN=tests/fixtures/overflow
BIN ?= tests/fixtures/overflow
run: ui fixtures
	$(PY) -m itterasshai $(BIN)

test: fixtures
	$(PY) -m pytest tests/unit tests/integration -q

test-unit:
	$(PY) -m pytest tests/unit -q

test-integration: fixtures
	$(PY) -m pytest tests/integration -q

test-ui:
	cd ui && $(PNPM) exec tsc --noEmit -p . && $(PNPM) exec vitest run

# Both engines: system Chromium, and Playwright's Firefox (Gecko, like Zen). Firefox is skipped if not installed.
e2e: ui fixtures
	ITT_BROWSER=chromium $(PY) -m pytest tests/e2e -q
	ITT_BROWSER=firefox $(PY) -m pytest tests/e2e -q

check: test test-ui e2e

fixtures:
	$(MAKE) -s -C tests/fixtures

tokens:
	$(PY) scripts/gen_tokens.py

ui:
	cd ui && $(PNPM) install --frozen-lockfile && $(PNPM) exec vite build

ui-dev:
	@echo "1) cd ui && $(PNPM) dev    2) $(PY) -m itterasshai --ui-dev http://127.0.0.1:5173 $(BIN)"
