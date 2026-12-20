"""Check local Markdown and HTML file references in an extracted archive."""
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

root = Path.cwd()
links = 0
missing = []
docs = sorted(root.rglob("*.md"))
for doc in docs:
    for md, html in re.findall(r'\]\(([^)]+)\)|(?:src|href)="([^"]+)"', doc.read_text()):
        target = urlsplit(md or html)
        if target.scheme or target.netloc or not target.path:
            continue
        links += 1
        path = (doc.parent / unquote(target.path)).resolve()
        if not path.is_relative_to(root) or not path.exists():
            missing.append(f"{doc.relative_to(root)} {target.path}")
print(f"documents={len(docs)} local_links={links} missing={len(missing)}")
if missing or not docs:
    raise SystemExit("\n".join(missing) or "no Markdown files")
