SHELL := bash

.PHONY: data check-model

# downloads, runs the sigma rules, then writes events, alerts and answer key
data:
	./scripts/fetch-raw.sh
	./scripts/generate-alerts.sh
	if [[ ! -v DATA_DIR && -f .env ]]; then source .env; fi; \
	data="$${DATA_DIR:?set DATA_DIR in .env or the environment}"; \
	uv run python -m hearsay.data_build "$$data/hits" "$$data"

# makes two calls to the model set in .env
check-model:
	uv run --env-file .env pytest -m live -s -q
