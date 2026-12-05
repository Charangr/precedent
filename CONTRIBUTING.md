# Contributing

```bash
pip install -r requirements-dev.txt
make test        # Python tests (engine, platform, SDK, API)
make lint        # ruff
cd sdk/js && npm test
```

- **New detection rule:** add it in `app/core/guard.py`, plus at least one positive and one *benign look-alike* case in `data/guard_eval.jsonl`. Check that `/evaluation` precision doesn't drop.
- **Schema change:** add an Alembic migration in `migrations/versions/`. Never edit an applied migration.
- Keep `app/core/` free of web and database imports.
- Commit messages: imperative mood, with a scope where useful (`guard: detect hex-encoded overrides`).
