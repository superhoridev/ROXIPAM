#!/usr/bin/env python3
"""Checks relative links, images and #anchors in README.md and docs/**/*.md.

Usage: python3 scripts/docs/check-links.py [--allow-missing PATH ...]
Exits 1 when a link points at a file or heading that does not exist.
External (http/https/mailto) links are not fetched.
"""
import re
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LINK = re.compile(r'!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)')
HTML_SRC = re.compile(r'<(?:img|a)\s[^>]*(?:src|href)="([^"]+)"', re.I)
HEADING = re.compile(r'^(#{1,6})\s+(.*?)\s*#*\s*$')
FENCE = re.compile(r'^\s*(```|~~~)')


def slugify(text: str) -> str:
    text = re.sub(r'`([^`]*)`', r'\1', text)
    text = re.sub(r'!?\[([^\]]*)\]\([^)]*\)', r'\1', text)
    text = re.sub(r'<[^>]+>', '', text)
    text = unicodedata.normalize('NFKD', text).lower()
    text = re.sub(r'[^\w\- ]', '', text)
    return text.replace(' ', '-')


def scan(path: Path):
    links, anchors, counts = [], set(), {}
    in_fence = False
    for no, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = HEADING.match(line)
        if m:
            slug = slugify(m.group(2))
            n = counts.get(slug, 0)
            counts[slug] = n + 1
            anchors.add(slug if n == 0 else f'{slug}-{n}')
        stripped = re.sub(r'`[^`]*`', '', line)
        for target in LINK.findall(stripped) + HTML_SRC.findall(stripped):
            links.append((no, target))
    return links, anchors


def main() -> int:
    allow = set(sys.argv[sys.argv.index('--allow-missing') + 1:]) if '--allow-missing' in sys.argv else set()
    files = [ROOT / 'README.md'] + sorted((ROOT / 'docs').rglob('*.md'))
    parsed = {f.resolve(): scan(f) for f in files}
    errors = 0
    checked = 0
    for f, (links, _) in parsed.items():
        for no, target in links:
            if re.match(r'^[a-z][a-z0-9+.-]*:', target, re.I):
                continue
            checked += 1
            path_part, _, anchor = target.partition('#')
            dest = f if path_part == '' else (f.parent / path_part).resolve()
            rel = dest.relative_to(ROOT) if dest.is_relative_to(ROOT) else dest
            where = f'{f.relative_to(ROOT)}:{no}'
            if not dest.exists():
                if str(rel) in allow:
                    continue
                print(f'{where}: missing file {target}')
                errors += 1
                continue
            if anchor and dest.suffix == '.md':
                if dest not in parsed:
                    parsed[dest] = scan(dest)
                if anchor not in parsed[dest][1]:
                    print(f'{where}: missing anchor #{anchor} in {rel}')
                    errors += 1
                elif '_' in anchor:
                    print(f'{where}: anchor #{anchor} has an underscore; /help drops underscores from heading ids, so reword the heading')
                    errors += 1
    print(f'{len(files)} files, {checked} relative links checked, {errors} problem(s)')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
