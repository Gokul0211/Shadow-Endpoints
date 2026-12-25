#!/usr/bin/env python3
"""
Client API inventory of a local directory: a tagged source tree, or the files a release ships.

    python tools/inventory.py DIR --out NEW.json [--services map.json] [--maps ignore|embedded]
                                  [--exclude GLOB ...] [--view source|shipped]

No network, no browser: every request the analyser makes is answered from DIR or refused, and refusals are
counted. The same input gives the same `result_sha256` whatever the file order or hash seed; time is kept
apart, under `cost`. OUT is never overwritten. Exit status: 0 complete, 2 partial, 1 nothing analysed.

An operation is (service, method, path):
  method   null unless the code shows it. It is never filled in with GET.
  path     holes are `{}`; letter case and a trailing slash are kept. `raw` has the names found in the code.
  service  from --services, else null. The map's keys are "same-origin", an origin ("https://api.example.org") or
           an unresolved base as reported in `base` ("{API_URL}"); its values are a name, or
           {"service": name, "prefix": "/api/v1"} when the base also carries a path.
  certainty  call: read off a call to a known HTTP client. shape: a .get("/x")-like call on something unknown.
             pattern: text extractors only.
"""
import argparse
import contextlib
import fnmatch
import hashlib
import io
import json
import os
import re
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from shadow_scanner import config  # noqa: E402
from shadow_scanner.core import diagnostics, run_meta  # noqa: E402
from shadow_scanner.reporting.report import final_rows  # noqa: E402
from shadow_scanner.static import valueflow  # noqa: E402
from shadow_scanner.static.analyzer import EnhancedStaticAnalyzer  # noqa: E402

SCHEMA = 'shadow-inventory/1'
ORIGIN = 'http://same-origin.invalid'       # .invalid never resolves (RFC 2606)
CODE = ('.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte')
HTML = ('.html', '.htm')
SKIP_DIRS = {'node_modules', '.git'}
NON_HTTP = {'WS': 'websocket', 'GRAPHQL': 'graphql'}
CERTAINTY = ('pattern', 'shape', 'call')
_HOLE = re.compile(r'\{[^{}/]*\}')
_SCRIPT = re.compile(r'<script\b([^>]*)>(.*?)</script\s*>', re.I | re.S)


class _Reply:
    def __init__(self, text):
        self.status_code = 404 if text is None else 200
        self.text = text or ''
        self.content = self.text.encode('utf-8')
        self.headers = {}

    def json(self):
        return json.loads(self.text)


class LocalSession:
    """Stands in for requests.Session: files of the directory, 404 for everything else."""

    def __init__(self, files):
        self.files, self.headers, self.cookies, self.refused = files, {}, {}, []

    def get(self, url, **_):
        text = self.files.get(url)
        if text is None:
            self.refused.append(url)
        return _Reply(text)

    def post(self, url, **_):
        self.refused.append(url)
        return _Reply(None)

    def request(self, method, url, **_):
        return self.get(url) if method.upper() == 'GET' else self.post(url)


def inline_scripts(html):
    """The page with everything but its inline JavaScript blanked, so line numbers stay valid."""
    out, end = [], 0

    def blank(s):
        return re.sub(r'[^\r\n]', ' ', s)
    for m in _SCRIPT.finditer(html):
        kind = re.search(r'\btype\s*=\s*["\']?([^"\'\s>]+)', m.group(1), re.I)
        if re.search(r'\bsrc\s*=', m.group(1), re.I) or (kind and not re.search(r'javascript|module|babel', kind.group(1), re.I)):
            continue
        out += [blank(html[end:m.start(2)]), m.group(2), ';']
        end = m.end(2) + 1
    return ''.join(out) + blank(html[end:]) if out else ''


def read_tree(root, exclude=(), maps='ignore'):
    """(manifest of every file, {label: code}). A label is the path inside root, `map!path` for map sources."""
    manifest, code = [], {}
    for folder, dirs, names in os.walk(root):
        for d in sorted(set(dirs) & SKIP_DIRS):
            manifest.append({'path': os.path.relpath(os.path.join(folder, d), root).replace(os.sep, '/') + '/',
                             'status': 'skipped', 'reason': 'dependency or VCS directory'})
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            full = os.path.join(folder, name)
            rel = os.path.relpath(full, root).replace(os.sep, '/')
            entry = {'path': rel, 'status': 'skipped'}
            manifest.append(entry)
            if os.path.islink(full):
                entry['reason'] = 'symbolic link'
                continue
            try:
                with open(full, 'rb') as f:
                    data = f.read()
            except OSError as exc:
                entry.update(status='failed', reason=f'unreadable: {type(exc).__name__}')
                continue
            entry.update(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))
            low = rel.lower()
            if any(fnmatch.fnmatch(rel, g) for g in exclude):
                entry['reason'] = 'excluded by option'
            elif low.endswith(('.d.ts', '.d.mts', '.d.cts')):
                entry['reason'] = 'type declarations'
            elif low.endswith('.map') and maps == 'ignore':
                entry['reason'] = 'source maps withheld'
            elif not low.endswith(CODE + HTML + ('.map',)):
                entry['reason'] = 'not client code'
            elif config.is_low_value_js(rel):
                entry['reason'] = 'polyfill or language runtime'
            else:
                try:
                    text = data.decode('utf-8-sig')
                    if low.endswith('.map'):
                        found = _map_sources(rel, json.loads(text))
                        entry['embedded_sources'] = len(found)
                        code.update(found)
                    else:
                        text = inline_scripts(text) if low.endswith(HTML) else text
                        if text.strip():
                            code[rel] = text
                    entry['status'] = 'processed'
                except (ValueError, AttributeError) as exc:        # bad UTF-8, bad JSON, not a map object
                    entry.update(status='failed', reason=f'undecodable: {type(exc).__name__}')
    return sorted(manifest, key=lambda e: e['path']), code


def _map_sources(rel, data):
    out = {}
    for src, text in zip(data.get('sources') or [], data.get('sourcesContent') or []):
        label = re.sub(r'^[a-z-]+://[^/]*/', '', str(src)).split('?')[0]
        label = re.sub(r'^(?:\.{1,2}/)+', '', label)
        if text and 'node_modules/' not in label and label.lower().endswith(CODE):
            out[f'{rel}!{label}'] = text
    return out


def _operation(ev, services):
    """(key, fields) of the operation one evidence item supports."""
    p = urllib.parse.urlsplit(ev['url'])
    detail = ev.get('detail') or {}
    origin = f'{p.scheme}://{p.netloc}'
    where = detail.get('base') or ('same-origin' if origin == ORIGIN else origin)
    mapped = services.get(where)
    if isinstance(mapped, dict):
        service, prefix = mapped.get('service'), mapped.get('prefix', '').rstrip('/')
    else:
        service, prefix = mapped, ''
    raw = prefix + (p.path or '/')
    if ev['method'] == 'GRAPHQL' and p.fragment:
        raw += '#' + p.fragment
    path = _HOLE.sub('{}', raw)
    value_flow = ev.get('extractor') == 'value_flow'
    flags = [f for f in ('uncalled', 'depthCutoff', 'widened') if detail.get(f)]
    if detail.get('base') and mapped is None:
        flags.append('base_unknown')
    if any('{}' in s and s != '{}' for s in path.split('/')):
        flags.append('partial_segment')
    source = ev['source'][len(ORIGIN) + 1:] if ev['source'].startswith(ORIGIN + '/') else ev['source']
    return {
        'service': service, 'method': ev['method'] if ev['method_explicit'] else None, 'path': path,
        'base': where, 'raw': raw, 'certainty': 'call' if value_flow and detail.get('known') else 'shape' if value_flow else 'pattern',
        'query': sorted(set(re.findall(r'(?:^|&)([^=&]+)', p.query))), 'params': ev.get('params') or [], 'flags': flags,
        'evidence': {'file': source, 'line': detail.get('line'), 'extractor': ev.get('extractor')},
    }


def operations(rows, services):
    """Group evidence into operations.

    A text extractor sees a string, not its base or verb: for client.get("/tasks") with a base it reports "/tasks" as
    well. So a text sighting only supports an operation that a call in the same file, or an operation with a verb at
    the same path, already accounts for. It is an operation of its own when nothing does."""
    items = [_operation(ev, services) for r in rows for ev in r['evidence']]
    calls, known = {}, {}
    for i in items:
        if i['certainty'] != 'pattern':
            calls.setdefault(i['evidence']['file'], set()).add((i['base'], i['method'], i['path']))
    out = {}
    for i in sorted(items, key=lambda i: (i['certainty'] == 'pattern', i['method'] is None)):
        own = i['base'], i['method'], i['path']
        support = set()
        if i['certainty'] == 'pattern':
            text = i['path']        # a call's path without its base, or the head of a concatenation: "/tasks/" + id
            support = {k for k in calls.get(i['evidence']['file'], ()) if i['method'] in (None, k[1])
                       and (k[2].endswith(text) or text.endswith('/') and k[2].startswith(text))}
            if not support and i['method'] is None:
                support = known.get((i['base'], i['path']), set())
        for k in sorted(support - {own}, key=str) or [own]:
            first = {**i, 'method': k[1], 'path': k[2], 'base': k[0]}
            op = out.setdefault(k, {**{f: first[f] for f in ('service', 'method', 'path', 'base')}, 'raw': set(), 'certainty': 'pattern',
                                    'query': set(), 'params': set(), 'flags': None, 'evidence': {}, 'text_sightings': 0})
            if k != own:
                op['text_sightings'] += 1
                continue
            if i['method']:
                known.setdefault((i['base'], i['path']), set()).add(own)
            op['certainty'] = max(op['certainty'], i['certainty'], key=CERTAINTY.index)
            op['flags'] = set(i['flags']) if op['flags'] is None else op['flags'] & set(i['flags'])   # flags every sighting has
            op['raw'].add(i['raw'])
            for f in ('query', 'params'):
                op[f] |= set(i[f])
            op['evidence'][json.dumps(i['evidence'], sort_keys=True)] = i['evidence']
    done = []
    for k in sorted(out, key=lambda k: (k[0], k[2], k[1] or '')):
        op = out[k]
        done.append({**op, 'raw': sorted(op['raw']), 'query': sorted(op['query']), 'params': sorted(op['params']),
                     'flags': sorted(op['flags']), 'evidence': [op['evidence'][e] for e in sorted(op['evidence'])]})
    return done


def build(root, services=None, exclude=(), maps='ignore', view=None):
    """The inventory of `root` as a dict."""
    t0 = time.time()
    services = services or {}
    manifest, code = read_tree(root, exclude, maps)
    diagnostics.reset()
    saved = config.PROBING_ENABLED, config.DISABLED_EXTRACTORS
    config.PROBING_ENABLED = False
    config.DISABLED_EXTRACTORS = set(saved[1]) | {'graphql_introspection'}      # asks a server
    try:
        settings = {'config_hash': run_meta.config_hash(config), 'maps': maps, 'exclude': sorted(exclude),
                    'max_file_bytes': valueflow.MAX_FILE_BYTES, 'max_total_bytes': valueflow.MAX_TOTAL_BYTES,
                    'time_budget_seconds': valueflow.TIME_BUDGET_SECONDS}
        session = LocalSession({f'{ORIGIN}/{k}': v for k, v in code.items()})
        an = EnhancedStaticAnalyzer(session, ORIGIN, workers=1)
        an._adopt_backend_api_host = lambda: None        # keep same-origin and API-host paths apart
        an.start_value_flow(session.files)
        with contextlib.redirect_stdout(io.StringIO()):
            an.scan(sorted(session.files), [])
            an.current_phase = '2.5'
            an.run_extractor('value_flow', an.run_value_flow)
            rows = final_rows(an)
            dropped = len(an.materialize()) - len(rows)
    finally:
        config.PROBING_ENABLED, config.DISABLED_EXTRACTORS = saved
    flow = an.value_flow_stats or {'skipped': 'did not run'}
    reasons = [f"{e['path']}: {e['reason']}" for e in manifest if e['status'] == 'failed']
    reasons += [f"value flow {k}: {flow[k]}" for k in ('skipped', 'failed') if isinstance(flow.get(k), str)]
    reasons += [f"{e['file'].replace(ORIGIN + '/', '')}: {e['error']}" for e in flow.get('parse_errors', [])]
    reasons += [f'value flow {k}: {flow[k]}' for k in (*valueflow.CUTOFFS, 'corpus_skipped_files') if flow.get(k)]
    reasons += [f"extractor {n}: {s['errors']} error(s)" for n, s in sorted(an.extractor_stats.items()) if s['errors']]
    ops = operations(rows, services)
    http = [o for o in ops if o['method'] not in NON_HTTP]
    for o in ops:
        if o['method'] in NON_HTTP:
            o['protocol'] = NON_HTTP[o['method']]
    result = {
        'operations': http,
        'non_http': [o for o in ops if o['method'] in NON_HTTP],
        'files': manifest,
        'completion': {'state': 'failed' if not code else 'partial' if reasons else 'complete',
                       'reasons': reasons if code else reasons + ['no client code found']},
        'counts': {'operations': len(http), 'method_unknown': sum(o['method'] is None for o in http),
                   'service_unknown': sum(o['service'] is None for o in http),
                   'by_certainty': {c: sum(o['certainty'] == c for o in http) for c in CERTAINTY},
                   'files': {s: sum(e['status'] == s for e in manifest) for s in ('processed', 'skipped', 'failed')},
                   'requests_refused': len(session.refused), 'rows_dropped_by_report_filter': dropped},
        'dropped_sightings': dict(sorted(getattr(an, 'rejected', {}).items())),
        'dropped_calls': [{**r, 'file': r['file'].replace(ORIGIN + '/', ''), 'url': urllib.parse.urlsplit(r['url'])._replace(query='').geturl()}
                          for r in flow.get('rejected', [])],
        'limits_hit': {'widened_values': flow.get('widenedFindings', 0),
                       'request_calls_with_unknown_url': flow.get('unknownUrls', 0) + flow.get('partial_urls', 0),
                       'guessed_calls_cut_short': flow.get('shapeWorkCutoffs', 0) + flow.get('shapeDepthCutoffs', 0),
                       'object_searches_cut_short': flow.get('originCutoffs', 0)},
        'survived_errors': {k: v['count'] for k, v in diagnostics.summary().items()},
    }
    body = {'schema': SCHEMA, 'view': view, 'input': os.path.basename(os.path.abspath(root)), 'services': services,
            'tool': {**run_meta.scanner_version_info(), 'node': valueflow._node_version() if valueflow.sidecar_available()[0] else None,
                     'python': sys.version.split()[0]},
            'settings': settings, **result}
    body['result_sha256'] = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
    body['cost'] = {'seconds': round(time.time() - t0, 2)}
    return body


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('dir')
    ap.add_argument('--out', required=True)
    ap.add_argument('--services', help='JSON file: base -> service (see above)')
    ap.add_argument('--maps', choices=('ignore', 'embedded'), default='ignore',
                    help='embedded: also read the original sources inside .map files (default: withhold them)')
    ap.add_argument('--exclude', action='append', default=[], metavar='GLOB', help='path pattern inside DIR, e.g. "e2e/*"')
    ap.add_argument('--view', choices=('source', 'shipped'), help='label stored in the record')
    a = ap.parse_args(argv)
    if not os.path.isdir(a.dir):
        ap.error(f'not a directory: {a.dir}')
    services = {}
    if a.services:
        with open(a.services, encoding='utf-8') as f:
            services = json.load(f)
    try:
        with open(a.out, 'x', encoding='utf-8') as f:
            pass
    except FileExistsError:
        ap.error(f'{a.out} exists; records are never overwritten')
    try:
        inv = build(a.dir, services, a.exclude, a.maps, a.view)
        with open(a.out, 'w', encoding='utf-8') as f:
            json.dump(inv, f, indent=1, sort_keys=True)
    except BaseException:
        os.remove(a.out)        # ours, created empty above
        raise
    c = inv['counts']
    print(f"{inv['completion']['state']}: {c['operations']} operations ({c['method_unknown']} without a method, "
          f"{c['service_unknown']} without a service), {c['files']['processed']} files read, {inv['cost']['seconds']}s")
    for r in inv['completion']['reasons'][:10]:
        print('  ! ' + r)
    return {'complete': 0, 'partial': 2, 'failed': 1}[inv['completion']['state']]


if __name__ == '__main__':
    sys.exit(main())
