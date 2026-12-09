.PHONY: install test test-fast lint policy up up-llm down demo token-analyst token-approver lock helm-sync redteam-llm

install:            ## entorno local con dependencias fijadas por hash
	uv venv --python 3.13 && uv pip install --require-hashes -r requirements.lock && uv pip install --no-deps -e . \
	  && uv pip install ruff bandit pip-audit pytest pytest-asyncio

test:               ## todo: unitarias, red team, paridad Python/OPA e integración (Temporal, NATS)
	uv run pytest -q

test-fast:          ## sin binarios externos
	uv run pytest -q -m "not integration and not llm"

lint:
	uv run ruff check src tests scripts && uv run ruff format --check src tests scripts
	uv run bandit -q -c pyproject.toml -r src && uv run pip-audit -r requirements.lock

policy:
	opa fmt --list --fail policies && opa check --strict policies && opa test policies -v

up:                 ## plataforma completa con el cerebro simulado (sin API key)
	test -f .env || cp .env.example .env
	docker compose up --build -d

up-llm:             ## con Claude real: exporte ANTHROPIC_API_KEY antes
	test -f .env || cp .env.example .env
	SOC_LLM_PROVIDER=anthropic docker compose up --build -d

down:
	docker compose down

demo:
	uv run python scripts/demo.py --url http://localhost:8000

token-analyst:
	@uv run python -m soc.devtools token --sub ana-analista --role soc_analyst

token-approver:
	@uv run python -m soc.devtools token --sub sup-maria --role soc_approver

redteam-llm:        ## red team con el modelo REAL (consume tokens): requiere ANTHROPIC_API_KEY
	SOC_LLM_PROVIDER=anthropic uv run pytest -q -m llm tests/test_redteam_llm.py

lock:               ## regenerar requirements.lock con hashes
	uv pip compile pyproject.toml --python-version 3.13 --generate-hashes -o requirements.lock

helm-sync:          ## copiar la política OPA al chart
	cp policies/actions.rego policies/data.json deploy/helm/soc/files/policies/
