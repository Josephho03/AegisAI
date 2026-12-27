.PHONY: help setup up down logs seed reset evaluate test test-backend test-frontend e2e lint train screenshots wipe
TEST_DB := aegis-test-db
TEST_URL := postgresql+psycopg://aegis:aegis@127.0.0.1:55432/aegis

help: ## Show this list
	@grep -E '^[a-z0-9-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

setup: ## Create .env with random local secrets
	@python3 scripts/setup_env.py
up: ## Build and start everything on http://localhost:8080
	docker compose up --build -d
down: ## Stop the stack and keep its data
	docker compose down
logs: ## Follow the API and worker logs
	docker compose logs -f api worker
seed: ## Run migrations and seeding again (safe to repeat)
	docker compose run --rm migrate
reset: ## Restore the lab to its approved state
	docker compose exec worker python -m app.reset
evaluate: ## Run every benchmark and copy the results to ml/results
	docker compose exec worker python -m app.evaluation
	docker compose cp worker:/srv/ml/results/. ml/results/
wipe: ## Stop the stack and DELETE its database and lab volumes
	docker compose down -v

test: test-backend test-frontend ## Backend, lab and frontend tests (needs uv, Node and Docker)
test-backend: ## Backend and lab tests on a throwaway Postgres
	@docker rm -f $(TEST_DB) >/dev/null 2>&1 || true
	docker run -d --rm --name $(TEST_DB) -p 127.0.0.1:55432:5432 --tmpfs /var/lib/postgresql/data -e POSTGRES_USER=aegis -e POSTGRES_PASSWORD=aegis -e POSTGRES_DB=aegis postgres:16-alpine >/dev/null
	@until docker exec $(TEST_DB) pg_isready -q -h 127.0.0.1 -U aegis; do sleep 1; done
	cd backend && AEGIS_TEST_DATABASE_URL=$(TEST_URL) uv run pytest -q; status=$$?; docker rm -f $(TEST_DB) >/dev/null; exit $$status
test-frontend: ## Frontend unit tests and production build
	cd frontend && npm ci --no-audit --no-fund && npm test && npm run build
e2e: ## Browser acceptance tests against the running stack
	cd e2e && npm ci --no-audit --no-fund && npx playwright install chromium && npm test
lint: ## Lint and type-check
	cd backend && uv run ruff check . ../lab ../ml ../sensor && uv run mypy app
	cd frontend && npm ci --no-audit --no-fund && npm run lint && npm run typecheck
train: ## Retrain the anomaly model locally
	cd backend && uv run python ../ml/train.py && uv run python ../ml/evaluate.py
screenshots: ## Refresh docs/screenshots from the running stack
	cd e2e && npm run screenshots
