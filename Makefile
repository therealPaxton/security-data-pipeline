.PHONY: setup up down sample api test lint

setup:            ## create .env from the template
	@test -f .env || (cp .env.example .env && echo "Created .env - change the passwords before 'make up'")

up: setup         ## build and start Postgres, Airflow and Grafana
	docker compose up -d --build

down:
	docker compose down

sample:           ## drop one batch of simulated logs into data/incoming
	python scripts/generate_sample_logs.py --out data/incoming

api:              ## run the API locally with auto-reload (needs SECURITY_DATABASE_URL and API_KEYS)
	PYTHONPATH=src uvicorn --factory secpipe.api.app:create_app --reload

test:             ## unit tests; set TEST_DATABASE_URL to also run the Postgres tests
	pytest -v

lint:
	ruff check .
