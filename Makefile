.PHONY: run test lint fmt migrate docker
run:      ; uvicorn app.main:app --reload
test:     ; pytest -q
lint:     ; ruff check .
fmt:      ; ruff format .
migrate:  ; alembic upgrade head
docker:   ; docker build -t precedent .
