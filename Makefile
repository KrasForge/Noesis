.PHONY: help install init doctor validate-packs serve test lint typecheck

help:
	@echo "Noesis v2.1 evidence engine commands"
	@echo ""
	@echo "  make install         - Install the v2.1 engine package and dev tools"
	@echo "  make init            - Create the local warehouse and control state databases"
	@echo "  make doctor          - Check databases, packs, and federated tables"
	@echo "  make validate-packs  - Validate mounted pack.toml definitions"
	@echo "  make serve           - Run the 13-tool FastMCP server on :8100"
	@echo "  make test            - Run the offline engine, sabotage, and concurrency tests"
	@echo "  make lint            - Run ruff check and format check"
	@echo "  make typecheck       - Run mypy --strict on src/noesis"

install:
	uv pip install --editable ".[dev]"

init:
	noesis init

doctor:
	noesis doctor

validate-packs:
	noesis validate-packs .

serve:
	noesis serve --transport http

test:
	python -m pytest -c pytest.engine.ini

lint:
	ruff check src/noesis tests/engine tests/epistemic_sabotage tests/concurrency scripts/area_inventory.py noesis
	ruff format --check src/noesis

typecheck:
	mypy --strict src/noesis
