"""Check both documentation trees from a checkout or offline evidence snapshot."""
from itertools import chain
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
EN = DOCS / "en"


def targets(page):
    for md, html in re.findall(r'\]\(([^)]+)\)|(?:src|href)="([^"]+)"', page.read_text()):
        link = urlsplit(md or html)
        if not link.scheme and not link.netloc and link.path:
            yield (page.parent / unquote(link.path)).resolve()


def pages():
    for folder in ("docs", "platform", "tools"):
        for page in (ROOT / folder).rglob("*.md"):
            if EN not in page.parents and not {"node_modules", "target", ".venv"}.intersection(page.parts):
                yield page


def check():
    pairs = []
    missing = []
    for source in sorted(pages()):
        mirror = EN / source.relative_to(DOCS if DOCS in source.parents else ROOT)
        pairs.append((source, mirror))
        if not mirror.is_file():
            missing.append(f"missing English page for {source.relative_to(ROOT)}")
    for idx, index in enumerate([DOCS / "README.md", EN / "README.md"]):
        linked = set(targets(index))
        for pair in pairs:
            if pair[idx] != index and pair[idx] not in linked:
                missing.append(f"not indexed: {pair[idx].relative_to(ROOT)}")
    expected = {mirror for _, mirror in pairs}
    for page in EN.rglob("*.md"):
        if page not in expected:
            missing.append(f"orphan page: {page.relative_to(ROOT)}")
    count = 0
    for page in [ROOT / "README.md", ROOT / "README.en.md", *chain.from_iterable(pairs)]:
        if not page.is_file():
            missing.append(f"missing page: {page.relative_to(ROOT)}")
            continue
        text = page.read_text()
        if len(re.findall(r"^```", text, re.MULTILINE)) % 2:
            missing.append(f"unclosed fenced block: {page.relative_to(ROOT)}")
        for dest in targets(page):
            count += 1
            if not dest.is_relative_to(ROOT) or not dest.exists():
                missing.append(f"{page.relative_to(ROOT)} -> {dest}")
    if missing:
        raise SystemExit("\n".join(missing))
    print(f"{len(pairs)+1} bilingual page pairs, {count} local file references")


if __name__ == "__main__":
    check()
