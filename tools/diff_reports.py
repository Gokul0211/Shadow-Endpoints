#!/usr/bin/env python3
"""
Compare two scanner reports, or two inventories (tools/inventory.py), of the same client.

Endpoints are keyed by (service, METHOD, path template). The scanned site itself is one service whatever its host, so
staging and production can be compared; any other host is a service of its own.

  added, removed  the reference appeared or disappeared in the CLIENT. Not proof that the server's API changed.
  uncertain       the path is on both sides, but one of them does not show the method (`?`): it may be the same call
  changed         same endpoint, different evidence (score moved by >= --min-delta, auth header, evidence kind)

Exit status: 0 no difference, 1 something added or removed (usable as a CI gate), 2 one side is incomplete, so what
it lacks proves nothing.

    python tools/diff_reports.py OLD.json NEW.json [--min-delta 15] [--json OUT] [--min-score 0] [--calls-only]
"""
import argparse
import json
import re
import sys
import urllib.parse

_HOLE = re.compile(r'\{[^{}/]*\}')


def _parts(e, home):
    """(service, method or '?', path template) of a report entry or an inventory operation."""
    if 'path' in e:                                   # inventory
        return e.get('service') or e['base'], (e.get('method') or '?').upper(), e['path']
    parsed = urllib.parse.urlsplit(e.get('endpoint', ''))
    path = parsed.path or '/'
    if parsed.fragment and (e.get('method') == 'GRAPHQL' or path.rstrip('/').endswith('/graphql')):
        path += '#' + parsed.fragment
    method = '?' if e.get('method_inferred') else (e.get('method') or '?').upper()
    return '' if parsed.netloc in ('', home) else parsed.netloc, method, _HOLE.sub('{}', path)


def _home(report):
    """Host of the scanned site; without metadata, the report's only host."""
    target = (report.get('scan_metadata') or {}).get('target')
    if target:
        return urllib.parse.urlsplit(target).netloc
    hosts = {urllib.parse.urlsplit(e.get('endpoint', '')).netloc for e in report.get('endpoints', [])}
    return hosts.pop() if len(hosts) == 1 else None


def index(report, min_score, calls_only=False):
    best, home = {}, _home(report)
    for e in report.get('endpoints') or report.get('operations', []) + report.get('non_http', []):
        if (e.get('confidence_score') or 0) < min_score or (calls_only and e.get('certainty', 'call') != 'call'):
            continue
        k = _parts(e, home)
        if k not in best or (e.get('confidence_score') or 0) > (best[k].get('confidence_score') or 0):
            best[k] = e
    return best


def incomplete(report):
    """Why absences in this report prove nothing, or None."""
    if 'completion' in report:
        c = report['completion']
        return None if c['state'] == 'complete' else f"{c['state']}: " + '; '.join(c['reasons'][:3])
    vf = (report.get('run') or {}).get('value_flow') or {}
    for k in ('skipped', 'failed', 'partial'):
        if vf.get(k):
            return f'value flow {k}' + (f': {vf[k]}' if isinstance(vf[k], str) else '')
    return None


def _settings(report):
    run = report.get('run') or {}
    tool = report.get('tool') or run.get('scanner') or {}
    return tool.get('source_sha256'), (report.get('settings') or run).get('config_hash'), (report.get('settings') or {}).get('maps')


def _name(k):
    return f'{k[1]} {k[0]}{k[2]}' if not k[0] or k[2].startswith('/') and '.' in k[0] else f'{k[1]} [{k[0]}] {k[2]}'


def diff(old, new, min_delta=15, min_score=0, calls_only=False):
    a, b = index(old, min_score, calls_only), index(new, min_score, calls_only)
    added, removed, uncertain, changed = [], [], [], []
    verbs = {}
    for side, keys in enumerate((a, b)):
        for service, method, path in keys:
            verbs.setdefault((service, path), (set(), set()))[side].add(method)
    for (service, path), (x, y) in sorted(verbs.items()):
        for here, there, out in ((y, x, added), (x, y, removed)):
            for m in sorted(here - there):
                if there and (m == '?' or '?' in there):
                    if m != '?' or not here - {'?'}:
                        uncertain.append((service, m, path, 'new' if out is added else 'old'))
                else:
                    out.append((service, m, path))
    for k in sorted(set(a) & set(b)):
        x, y = a[k], b[k]
        notes = []
        d = (y.get('confidence_score') or 0) - (x.get('confidence_score') or 0)
        if abs(d) >= min_delta:
            notes.append(f'score {x.get("confidence_score")} -> {y.get("confidence_score")}')
        for f in ('auth_required', 'auth_header_observed'):
            if x.get(f) != y.get(f):
                notes.append(f'{f} {x.get(f)} -> {y.get(f)}')
        kinds = set((y.get('origin') or {}).get('evidence_kinds', [])) - set((x.get('origin') or {}).get('evidence_kinds', []))
        if kinds:
            notes.append('new evidence kind: ' + ', '.join(sorted(kinds)))
        if notes:
            changed.append({'endpoint': _name(k), 'changes': notes})
    warnings = [f'{side} is incomplete ({why})' for side, why in (('old', incomplete(old)), ('new', incomplete(new))) if why]
    comparable = not warnings
    if any(p and q and p != q for p, q in zip(_settings(old), _settings(new))):
        warnings.append('the two were made with different tool versions or settings')
    return {'old_total': len(a), 'new_total': len(b), 'comparable': comparable, 'warnings': warnings,
            'added': [_name(k) for k in added], 'removed': [_name(k) for k in removed],
            'uncertain': [f'{_name(k[:3])} (only in {k[3]})' for k in uncertain], 'changed': changed}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('old')
    ap.add_argument('new')
    ap.add_argument('--min-delta', type=int, default=15)
    ap.add_argument('--min-score', type=int, default=0)
    ap.add_argument('--calls-only', action='store_true', help='inventories: only operations read off a call')
    ap.add_argument('--json')
    args = ap.parse_args(argv)
    sides = []
    for path in (args.old, args.new):
        with open(path, encoding='utf-8') as f:
            sides.append(json.load(f))
    res = diff(*sides, args.min_delta, args.min_score, args.calls_only)
    print(f'{res["old_total"]} -> {res["new_total"]} endpoints; +{len(res["added"])} -{len(res["removed"])} ~{len(res["changed"])} ?{len(res["uncertain"])}')
    for w in res['warnings']:
        print(f'  ! {w}')
    for label, sign in (('added', '+'), ('removed', '-'), ('uncertain', '?')):
        for e in res[label]:
            print(f'  {sign} {e}')
    for c in res['changed']:
        print(f'  ~ {c["endpoint"]}: ' + '; '.join(c['changes']))
    if args.json:
        with open(args.json, 'w', encoding='utf-8') as f:
            json.dump(res, f, indent=2)
    return 2 if not res['comparable'] else 1 if res['added'] or res['removed'] else 0


if __name__ == '__main__':
    sys.exit(main())
