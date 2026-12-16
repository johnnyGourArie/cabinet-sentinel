# Cabinet Sentinel. Everything here is plain Python 3.9+ (standard library only) and make.
# Run from the cabinet root. Only live-setup and live-demo talk to a network.

PY ?= python3
SENTINEL = $(PY) engine/sentinel.py
PORT ?= 8765
VENV ?= .venv
LIVE_PY = $(VENV)/bin/python

.PHONY: help doctor reset reference-reports scan board apply regression ledger serve test test-live ui-test seal check-seal check scripted-demo live-setup live-demo clean

help:
	@echo "Cabinet Sentinel"
	@echo ""
	@echo "  make doctor             Check this computer has what Sentinel needs (Python, make, Node, agent CLI)"
	@echo "  make reset              Fresh synthetic company, scan, and sample analyst reports"
	@echo "  make serve              Open the dashboard at http://127.0.0.1:$(PORT) (stand-in for Cabinet)"
	@echo "  make apply              Apply approved plans, then run the regression and ledger checks"
	@echo "  make scan               Re-scan and refresh findings and proposals"
	@echo "  make test               Run the unit tests"
	@echo "  make ui-test            Drive the dashboard in a real browser (needs: cd tests/ui && npm install)"
	@echo "  make check              Tests and dashboard seal check"
	@echo "  make scripted-demo      Run the whole story in the terminal with a simulated approval"
	@echo "  make seal               Re-seal the dashboard Content-Security-Policy after editing it"
	@echo "  make live-setup         Once: a local .venv with the Anthropic SDK, for the live agent run"
	@echo "  make live-demo          The agents on a real Claude model (needs an Anthropic API key). ONLY=<finding> for one"
	@echo ""
	@echo "Inside Cabinet, run: npx cabinetai run   (from this folder)"

# Read-only check of the prerequisites. Prints what to install when something is missing.
doctor:
	$(PY) engine/doctor.py

# Back to the starting position: Dana's finding is waiting for a human decision.
reset:
	$(SENTINEL) init-demo
	$(SENTINEL) audit
	$(MAKE) --no-print-directory reference-reports

# Copies the hand-written sample reports into place. They are labelled as samples in the dashboard.
# Real reports come from the analyst agents. These let you see the product without a language model.
reference-reports:
	@for f in examples/reference-reports/*.md; do \
	  name=$$(basename "$$f"); \
	  case "$$name" in \
	    INC-*) cp "$$f" "sentinel/incidents/$$name" ;; \
	    *)     cp "$$f" "sentinel/analysis/$$name" ;; \
	  esac; \
	done
	$(SENTINEL) check-report sentinel/analysis sentinel/incidents
	$(SENTINEL) board

scan:
	$(SENTINEL) audit

board:
	$(SENTINEL) board

# Only plans a human approved in the dashboard are applied. The engine refuses everything else.
apply:
	$(SENTINEL) apply --verbose
	$(SENTINEL) regression
	$(SENTINEL) verify-ledger

regression:
	$(SENTINEL) regression

ledger:
	$(SENTINEL) verify-ledger

# Local stand-in for Cabinet's file API, so the dashboard works without Cabinet.
# AUTO_APPLY=1 also runs the apply step right after you press Approve.
serve:
	$(PY) engine/dev_server.py --port $(PORT) $(if $(AUTO_APPLY),--auto-apply,)

test:
	$(PY) -m unittest discover -s engine/tests

# Needs Node and Playwright, see tests/ui/ui_test.js. Works on a temporary copy, never on this folder.
ui-test:
	node tests/ui/ui_test.js

seal:
	$(PY) engine/seal_dashboard.py

check-seal:
	$(PY) engine/seal_dashboard.py --check

test-live:
	$(PY) -m unittest discover -s live/tests

check: test test-live check-seal

# Replays the whole scenario with no language model and no browser.
scripted-demo:
	$(SENTINEL) demo

# The live agent run. The only part of this folder that talks to a network: the Anthropic API.
# The agents can read engine output and write reports. They have no tool that changes access.
live-setup:
	@$(PY) -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else "The live run needs Python 3.10 or newer, for the Anthropic SDK. Try: make live-setup PY=python3.12")'
	$(PY) -m venv $(VENV)
	$(LIVE_PY) -m pip install -r live/requirements.txt

live-demo:
	@test -x $(LIVE_PY) || { echo "Run make live-setup first."; exit 1; }
	$(LIVE_PY) live/sentinel_live.py $(if $(ONLY),--only $(ONLY),)

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
