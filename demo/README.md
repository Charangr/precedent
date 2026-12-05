# In-browser demo

`index.html` is a single self-contained page that runs the Precedent engine in the browser
(published to GitHub Pages by `.github/workflows/pages.yml`).

- `engine.js` is a port of `app/core` (guard, world IDs, extraction, scoring, Scope Guard).
- `export_rules.py` exports the Python rules and reference outputs; `parity.cjs` checks the
  JavaScript port gives identical results.

Rebuild after changing rules in Python:

```bash
python demo/export_rules.py demo && node demo/parity.cjs   # must print PARITY OK
python demo/build_page.py                                   # writes demo/index.html
```
