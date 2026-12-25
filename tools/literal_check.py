#!/usr/bin/env python3
"""
Independent presence check: which expected paths are written out in a directory's files?

    python tools/literal_check.py EXPECTED.json DIR --out LABELS.json

This is the reference the scanner is judged against, so it imports nothing from the scanner, and it must be run
(and its output kept) BEFORE any inventory of DIR is opened. EXPECTED is written by hand from the workflow record:

    [{"id": "op1", "spellings": ["/api/tasks/{id}/comments", "/tasks/{id}/comments"]}, ...]

`{name}` stands for a value the client fills in. For every operation the best class found is reported:
  full         a spelling, complete, with a boundary on both sides. For a path with values this means one
               expression: `/tasks/${id}/comments`, "/tasks/"+id+"/comments", "/tasks/".concat(id,"/comments").
  fragments    no full match, but one file holds every literal piece of a spelling (pieces of 4+ characters)
  absent       neither. NOT evidence of removal: the path may be built in a way no text search sees.
Every hit records file, line, column and where it is: code, comment, or an original embedded in a source map.
A method is never judged. OUT is never overwritten.
"""
import argparse
import hashlib
import json
import os
import re
import sys

SCHEMA = 'literal-check/1'
SKIP_DIRS = {'node_modules', '.git'}
TEXT = ('.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte', '.html', '.htm', '.json', '.map')
_VALUE = re.compile(r'\{[^{}/]+\}')
_Q = r'["\'`]'
# what may stand where the path has a value: ${x}, :x, {x}, "+x+", ".concat(x,"
_FILLED = (r'(?:\$\{[^{}]{1,120}\}|:[A-Za-z_]\w*|\{[^{}/]{1,60}\}'
           rf'|{_Q}\s*\+[^"\'`;]{{1,120}}\+\s*{_Q}|{_Q}\s*\.concat\([^"\'`;]{{1,120}},\s*{_Q})')
_FILLED_END = rf'(?:\$\{{[^{{}}]{{1,120}}\}}|:[A-Za-z_]\w*|\{{[^{{}}/]{{1,60}}\}}|(?={_Q}\s*(?:\+|\.concat\()))'
MAX_HITS = 50


def pattern(spelling):
    pieces = _VALUE.split(spelling)
    out = ''
    for i, piece in enumerate(pieces):
        out += re.escape(piece)
        if i < len(pieces) - 1:
            out += _FILLED_END if i == len(pieces) - 2 and not pieces[-1] else _FILLED
    return re.compile(r'(?<![\w/.-])' + out + r'(?![\w/{$-]|\.\w)' if spelling.startswith('/') else out)


def comments(code):
    """[(start, end)] of the comments of JavaScript text.
    shortcut: regex literals are recognised by the character before them; check comment hits by eye."""
    spans, i, n, last = [], 0, len(code), ''
    while i < n:
        c = code[i]
        if c in '"\'':
            j = i + 1
            while j < n and code[j] != c and code[j] != '\n':
                j += 2 if code[j] == '\\' else 1
            i, last = j + 1, c
        elif c == '`':
            j = i + 1
            while j < n and code[j] != '`':
                j += 2 if code[j] == '\\' else 1
            i, last = j + 1, c
        elif code.startswith('//', i) or code.startswith('/*', i):
            end = code.find('\n', i) if code[i + 1] == '/' else code.find('*/', i + 2)
            end = n if end < 0 else end + (0 if code[i + 1] == '/' else 2)
            spans.append((i, end))
            i = end
        elif c == '/' and (not last or last in '(,=:[!&|?{};+\n'):
            m = re.compile(r'/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/').match(code, i)
            i, last = (m.end(), '/') if m else (i + 1, c)
        else:
            if not c.isspace():
                last = c
            i += 1
    return spans


def texts(root):
    """Yield (manifest entry, [(label, place, text)])."""
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            full = os.path.join(folder, name)
            rel = os.path.relpath(full, root).replace(os.sep, '/')
            entry = {'path': rel}
            if os.path.islink(full) or not rel.lower().endswith(TEXT):
                yield {**entry, 'status': 'not searched'}, []
                continue
            with open(full, 'rb') as f:
                data = f.read()
            entry.update(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data), status='searched')
            try:
                text = data.decode('utf-8-sig')
                if rel.lower().endswith('.map'):
                    m = json.loads(text)
                    out = [(f'{rel}!{s}', 'embedded_original', c) for s, c in zip(m.get('sources') or [], m.get('sourcesContent') or []) if c]
                else:
                    out = [(rel, 'code', text)]
            except (ValueError, AttributeError) as exc:
                yield {**entry, 'status': 'unreadable', 'reason': type(exc).__name__}, []
                continue
            yield entry, out


def check(expected, root):
    ops = [{'id': e['id'], 'spellings': list(e['spellings']), 'full': [], 'more_hits': 0, 'fragment_files': []} for e in expected]
    if len({o['id'] for o in ops}) != len(ops):
        raise ValueError('duplicate operation ids')
    compiled = [[(s, pattern(s), [p for p in _VALUE.split(s) if len(p) >= 4]) for s in o['spellings']] for o in ops]
    files = []
    for entry, parts in texts(root):
        files.append(entry)
        for label, place, text in parts:
            spans = None
            for op, spellings in zip(ops, compiled):
                hit = False
                for spelling, rx, pieces in spellings:
                    if not all(p in text for p in pieces):
                        continue
                    for m in rx.finditer(text):
                        hit = True
                        if len(op['full']) >= MAX_HITS:
                            op['more_hits'] += 1
                            continue
                        if spans is None:
                            spans = comments(text)
                        at = m.start()
                        op['full'].append({'file': label, 'line': text.count('\n', 0, at) + 1, 'column': at - (text.rfind('\n', 0, at) + 1),
                                           'where': 'comment' if place == 'code' and any(a <= at < b for a, b in spans) else place,
                                           'spelling': spelling})
                if not hit and any(pieces and all(p in text for p in pieces) for _, _, pieces in spellings):
                    op['fragment_files'].append({'file': label, 'where': place})
    for op in ops:
        op['places'] = sorted({h['where'] for h in op['full']})
        op['class'] = 'full' if op['full'] else 'fragments' if op['fragment_files'] else 'absent'
    return ops, files


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('expected')
    ap.add_argument('dir')
    ap.add_argument('--out', required=True)
    a = ap.parse_args(argv)
    if not os.path.isdir(a.dir):
        ap.error(f'not a directory: {a.dir}')
    if os.path.exists(a.out):
        ap.error(f'{a.out} exists; records are never overwritten')
    with open(a.expected, 'rb') as f:
        raw = f.read()
    ops, files = check(json.loads(raw), a.dir)
    with open(__file__, 'rb') as f:
        rules = hashlib.sha256(f.read().replace(b'\r\n', b'\n')).hexdigest()
    rec = {'schema': SCHEMA, 'expected_sha256': hashlib.sha256(raw).hexdigest(), 'rules_sha256': rules,
           'complete': not any(f['status'] == 'unreadable' for f in files), 'operations': ops, 'files': files}
    with open(a.out, 'x', encoding='utf-8') as f:
        json.dump(rec, f, indent=1, sort_keys=True)
    n = {c: sum(o['class'] == c for o in ops) for c in ('full', 'fragments', 'absent')}
    print(f"{len(ops)} operations: {n['full']} full, {n['fragments']} fragments, {n['absent']} absent; "
          f"{sum(f['status'] == 'searched' for f in files)} files searched" + ('' if rec['complete'] else ' - SOME FILES UNREADABLE'))
    return 0 if rec['complete'] else 2


if __name__ == '__main__':
    sys.exit(main())
