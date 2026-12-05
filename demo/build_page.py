"""Inline engine.js + data.json into template2.html -> index.html (one self-contained page)."""
from pathlib import Path

d = Path(__file__).resolve().parent
engine = (d / "engine.js").read_text(encoding="utf-8").replace(
    'if (typeof module !== "undefined") module.exports = { makeEngine };', "")
data = (d / "data.json").read_text(encoding="utf-8").replace("</", "<\\/")
page = (d / "template2.html").read_text(encoding="utf-8").replace("/*ENGINE*/", engine).replace("/*DATA*/", data)
(d / "index.html").write_text(page, encoding="utf-8")
print(f"wrote {d / 'index.html'} ({len(page):,} bytes)")
