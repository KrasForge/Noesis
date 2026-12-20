.PHONY: help install init doctor test-cli policy-monitor legacy-help demo rag-up rag-down rag-migrate rag-connect rag-reset rag-logs rag-index contract.publish contract.validate models models-verify

# Default target
help:
	@echo "Noesis local-first commands"
	@echo ""
	@echo "  make install      - Install the minimal package and noesis command"
	@echo "  make init         - Create .noesis config and local warehouse"
	@echo "  make doctor       - Diagnose local readiness without network access"
	@echo "  make test-cli     - Run the CLI acceptance tests"
	@echo "  make policy-monitor - Run the offline policy-monitor workflow"
	@echo "  make legacy-help  - Show retained advanced infrastructure recipes"

install:
	python -m pip install -e ".[minimal]"

init:
	noesis init

doctor:
	noesis doctor

test-cli:
	python -m pytest tests/unit/cli -q

policy-monitor:
	python3 scripts/policy_monitor_demo.py

legacy-help:
	@echo "Advanced compatibility and infrastructure recipes"
	@echo ""
	@echo "Demo:"
	@echo "  demo             - Run the offline end-to-end pipeline demo (no Docker/Kafka/Spark)"
	@echo "  demo-api         - Run demo then launch FastAPI on port 8000"
	@echo ""
	@echo "Vector Store & RAG:"
	@echo "  rag-up           - Start PostgreSQL with pgvector extension"
	@echo "  rag-down         - Stop vector store services"
	@echo "  rag-migrate      - Run database migrations for vector store"
	@echo "  rag-connect      - Connect to vector database"
	@echo "  rag-reset        - Reset vector database (WARNING: deletes all data)"
	@echo "  rag-logs         - Show vector store logs"
	@echo "  rag-index        - Run RAG indexer on sample data (Issue #230)"
	@echo ""
	@echo "Contract Management (Issue #357):"
	@echo "  contract.publish - Publish Avro schema to Schema Registry"
	@echo "  contract.validate - Validate JSON events against schemas"
	@echo ""
	@echo "URLs:"
	@echo "  pgAdmin:     http://localhost:5050 (admin@neuronews.com/admin)"

# Airflow and Marquez orchestration targets

# Build custom Airflow image with OpenLineage (Issue #187)
# Test OpenLineage integration (Issue #187)
# Test news pipeline DAG (Issue #189)
# Test timezone and SLA configuration (Issue #190)
# Test lineage naming convention (Issue #193)
# Test bootstrap script functionality (Issue #194)
# Additional utility targets
# Vector Store & RAG targets (Issue #227)

rag-up:
	@echo "🚀 Starting PostgreSQL with pgvector extension..."
	@cd docker/vector && docker-compose -f docker-compose.rag.yml up -d
	@echo ""
	@echo "✅ Vector store services started!"
	@echo "🐘 PostgreSQL: localhost:5433"
	@echo "🔍 pgAdmin: http://localhost:5050 (admin@neuronews.com/admin)"
	@echo "🗄️  Database: neuronews_vector"
	@echo "👤 User: neuronews"
	@echo ""
	@echo "Use 'make rag-migrate' to initialize schema"
	@echo "Use 'make rag-down' to stop services"

rag-down:
	@echo "🛑 Stopping vector store services..."
	@cd docker/vector && docker-compose -f docker-compose.rag.yml down
	@echo "✅ Vector store services stopped!"

rag-migrate:
	@echo "🔄 Running vector store migrations..."
	@echo "Waiting for PostgreSQL to be ready..."
	@timeout 60 sh -c 'until docker exec neuronews-postgres-vector pg_isready -U neuronews -d neuronews_vector; do sleep 2; done'
	@echo "Running migration 0001_init_pgvector.sql..."
	@docker exec -i neuronews-postgres-vector psql -U neuronews -d neuronews_vector < migrations/pg/0001_init_pgvector.sql
	@echo "Running migration 0002_schema_chunks.sql..."
	@docker exec -i neuronews-postgres-vector psql -U neuronews -d neuronews_vector < migrations/pg/0002_schema_chunks.sql
	@echo ""
	@echo "✅ Vector store migrations completed!"
	@echo "📊 Tables created: documents, chunks, embeddings, inverted_terms, search_logs"
	@echo "🔍 Indexes created: IVFFlat vector indexes for optimal similarity search"
	@echo "⚡ Functions created: search_similar_documents(), cosine_similarity(), etc."

rag-connect:
	@echo "🔌 Connecting to vector database..."
	@docker exec -it neuronews-postgres-vector psql -U neuronews -d neuronews_vector

rag-reset:
	@echo "⚠️  WARNING: This will delete ALL vector store data!"
	@read -p "Are you sure? Type 'yes' to continue: " confirm && [ "$$confirm" = "yes" ] || exit 1
	@echo "🗑️  Resetting vector database..."
	@cd docker/vector && docker-compose -f docker-compose.rag.yml down -v
	@cd docker/vector && docker-compose -f docker-compose.rag.yml up -d
	@echo "Waiting for PostgreSQL to be ready..."
	@timeout 60 sh -c 'until docker exec neuronews-postgres-vector pg_isready -U neuronews -d neuronews_vector; do sleep 2; done'
	@make rag-migrate
	@echo "✅ Vector database reset complete!"

rag-logs:
	@echo "📄 Showing vector store logs..."
	@cd docker/vector && docker-compose -f docker-compose.rag.yml logs -f

# RAG Indexer target (Issue #230)
rag-index:
	@echo "🔍 Running RAG indexer on sample data..."
	@if [ -z "$(SAMPLE_PATH)" ]; then \
		echo "⚠️  SAMPLE_PATH not specified, using default: data/silver/news/*.parquet"; \
		SAMPLE_PATH="data/silver/news/*.parquet"; \
	fi; \
	echo "📂 Processing: $$SAMPLE_PATH"; \
	python jobs/rag/cli_indexer.py "$$SAMPLE_PATH" --config configs/indexer.yaml
	@echo "✅ RAG indexing complete! Check database for upserted records."

# Contract Management targets (Issue #357)

contract.publish:
	@echo "📄 Publishing Avro schema to Schema Registry..."
	@python scripts/contracts/publish_schema.py \
		contracts/schemas/avro/article-ingest-v1.avsc \
		--registry-url http://localhost:8081 \
		--subject neuronews.ArticleIngest-value
	@echo "✅ Schema published successfully!"

contract.validate:
	@echo "🔍 Validating JSON events against schemas..."
	@if [ -d "contracts/examples/article-ingest-v1" ]; then \
		python scripts/contracts/validate_event.py contracts/examples/article-ingest-v1/ \
			--avro-schema contracts/schemas/avro/article-ingest-v1.avsc \
			--json-schema contracts/schemas/jsonschema/article-ingest-v1.json \
			--directory; \
	else \
		echo "⚠️  Example events directory not found: contracts/examples/article-ingest-v1"; \
		echo "Creating sample validation with any JSON files in schemas/..."; \
		find contracts/schemas/ -name "*.json" | head -1 | xargs -I {} python scripts/contracts/validate_event.py {} \
			--avro-schema contracts/schemas/avro/article-ingest-v1.avsc; \
	fi
	@echo "✅ Event validation complete!"

models:
	@echo "Fetching pinned pretrained model backends (NLI + claim detection)..."
	python3 -m src.argument_mining.fetch_models

models-verify:
	python3 -m src.argument_mining.fetch_models --check

kb-brief:
	@echo "Harvesting feeds and rendering the daily brief..."
	python3 scripts/kb_brief.py --harvest

kb-bootstrap:
	@echo "Bootstrapping knowledge domains (seed feeds + harvest + membership)..."
	python3 scripts/kb_bootstrap.py

kb-bootstrap-offline:
	@echo "Bootstrapping knowledge domains (offline: seed + membership only)..."
	python3 scripts/kb_bootstrap.py --no-harvest

knowledge-engine-reference:
	@echo "Running the Knowledge Engine 1.0 reference workflow..."
	python3 scripts/knowledge_engine_reference.py --exercise-recovery

source-pack-check:
	@echo "Validating production source packs and replaying pinned fixtures..."
	python3 scripts/source_pack_conformance.py

source-pack-runtime-check:
	@echo "Executing all production source packs against pinned fixtures..."
	python3 scripts/source_pack_runtime_reference.py

knowledge-maintenance-check:
	@echo "Running continuous knowledge-maintenance conformance..."
	python3 scripts/knowledge_maintenance_reference.py

unified-query-check:
	@echo "Running the unified Knowledge Engine query conformance suite..."
	python3 scripts/unified_query_conformance.py

demo:
	@echo "Running NeuroNews offline demo pipeline..."
	python3 scripts/demo.py

evidence-showcase:
	@echo "Running the offline verifiable-evidence showcase..."
	python3 scripts/evidence_showcase.py

demo-api:
	@echo "Running NeuroNews offline demo pipeline (with API server)..."
	python3 scripts/demo.py --open-api
