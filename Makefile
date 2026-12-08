# Common tasks. Run `make help` for the list.
PYTHON ?= python3
VENV   := .venv
BIN    := $(VENV)/bin

.PHONY: help setup setup-dl train train-dl eval compare demo serve watch-demo test lint docker clean

help:
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

$(BIN)/alert-triage:
	$(PYTHON) -m venv $(VENV)
	$(BIN)/pip install --quiet --upgrade pip
	$(BIN)/pip install --quiet -e ".[dev,ml]"

setup: $(BIN)/alert-triage ## create .venv and install with ML extras

setup-dl: setup ## also install CPU-only PyTorch for the dl classifier
	$(BIN)/pip install --quiet torch --index-url https://download.pytorch.org/whl/cpu
	$(BIN)/pip install --quiet -e ".[dev,ml,dl]"

models/ml.joblib: | setup
	$(BIN)/alert-triage train ml

train: models/ml.joblib ## train the ML model (seconds)

train-dl: setup-dl ## train the deep-learning model (~10 s)
	$(BIN)/alert-triage train dl

eval: train ## score baseline and ML on the golden set
	$(BIN)/alert-triage eval -q
	$(BIN)/alert-triage eval -q -c ml

compare: train ## side-by-side table
	$(BIN)/alert-triage compare baseline ml

demo: train ## triage the sample alerts in examples/alerts.json
	$(BIN)/alert-triage classify -c ml examples/alerts.json

serve: train ## run the HTTP API on 127.0.0.1:8080 with the ML model
	$(BIN)/alert-triage serve -c ml

watch-demo: train ## follow a demo alerts file; append to it from another terminal
	@mkdir -p reports && touch reports/demo-alerts.json
	@echo "In another terminal: cat examples/alerts.json >> reports/demo-alerts.json"
	$(BIN)/alert-triage watch -c ml reports/demo-alerts.json

test: setup ## run the tests
	$(BIN)/pytest

lint: setup ## ruff + mypy
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .
	$(BIN)/mypy

docker: ## build the image (ML model trained inside)
	docker build -t llm-alert-triage:local .

clean: ## remove trained models and reports
	rm -rf models reports
