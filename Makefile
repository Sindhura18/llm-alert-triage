# Common tasks. Run `make help` for the list.
PYTHON ?= python3
VENV   := .venv
BIN    := $(VENV)/bin

.PHONY: help setup setup-dl train train-dl eval compare real-data eval-real incidents serve test lint docker lab lab-up lab-feed lab-attack lab-test lab-down clean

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

data/real/ait-eval.jsonl:
	$(PYTHON) scripts/build_ait_dataset.py --stream

data/real/ait-eval-stream.jsonl.gz:
	$(PYTHON) scripts/build_ait_dataset.py --stream

real-data: data/real/ait-eval.jsonl ## download the AIT Alert Data Set (~100 MB) and build labelled sets

eval-real: real-data setup ## score on real alerts: generated-only training vs adding real networks
	$(BIN)/alert-triage train ml --out models/ml-generated.joblib > /dev/null
	TRIAGE_ML_MODEL=models/ml-generated.joblib $(BIN)/alert-triage compare baseline ml \
	  --config config/ait.toml --dataset data/real/ait-eval.jsonl
	$(BIN)/alert-triage train ml --config config/ait.toml --out models/ml-real.joblib \
	  --train-data data/real/ait-train.jsonl --add-generated > /dev/null
	TRIAGE_ML_MODEL=models/ml-real.joblib $(BIN)/alert-triage compare baseline ml \
	  --config config/ait.toml --dataset data/real/ait-eval.jsonl

incidents: real-data data/real/ait-eval-stream.jsonl.gz setup ## group the real alert stream into incidents: alerts vs tickets
	$(BIN)/alert-triage incidents --config config/ait.toml --dataset data/real/ait-eval-stream.jsonl.gz
	$(BIN)/alert-triage train ml --config config/ait.toml --out models/ml-real.joblib \
	  --train-data data/real/ait-train.jsonl --add-generated > /dev/null
	TRIAGE_ML_MODEL=models/ml-real.joblib $(BIN)/alert-triage incidents -c ml \
	  --config config/ait.toml --dataset data/real/ait-eval-stream.jsonl.gz

serve: train ## run the HTTP API on 127.0.0.1:8080 with the ML model
	$(BIN)/alert-triage serve -c ml

test: setup ## run the tests
	$(BIN)/pytest

lint: setup ## ruff + mypy
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .
	$(BIN)/mypy

docker: ## build the image (ML model trained inside)
	docker build -t llm-alert-triage:local .

# The lab judges "night" in your local zone, taken from the host.
TRIAGE_TIMEZONE ?= $(shell readlink /etc/localtime 2>/dev/null | sed 's\#.*/zoneinfo/\#\#')
export TRIAGE_TIMEZONE
LAB := docker compose -f lab/compose.yml

lab: lab-up lab-feed ## start the live Wazuh lab and follow verdicts as they happen

lab-up: ## start the live lab in the background
	$(LAB) up -d --build --wait api wazuh
	$(LAB) up -d traffic feed

lab-feed: ## follow live verdicts (Ctrl-C stops following, not the lab)
	$(LAB) logs -f --no-log-prefix feed

lab-attack: ## trigger one scenario now, e.g. make lab-attack S=bruteforce_success
	$(LAB) exec traffic python3 /lab/traffic.py once $(or $(S),bruteforce_success)

lab-test: ## end-to-end check: fire scenarios, expect the right verdict alerts
	$(LAB) up -d --build --wait api wazuh
	$(PYTHON) lab/smoke_test.py

lab-down: ## stop the lab and delete its data
	$(LAB) down -v

clean: ## remove trained models and reports
	rm -rf models reports
