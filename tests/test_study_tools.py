"""tools/inventory.py, tools/literal_check.py and the protocol rules in tools/diff_reports.py. No network."""
import ast
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
sys.path.insert(0, ROOT)

import diff_reports  # noqa: E402
import inventory  # noqa: E402
import literal_check  # noqa: E402
from shadow_scanner.static.valueflow import sidecar_available  # noqa: E402

APP = {
    'src/api.ts': '''import axios from 'axios'
export const http = axios.create({ baseURL: window.API_URL })
export const getTask = (id: number) => http.get(`/tasks/${id}`)
export async function call(path: string, init?: RequestInit) { return fetch('/api' + path, init) }
export const save = (o: any) => fetch('/api/save', o)
call('/ping'); call('/items/', { method: 'POST' })
''',
    'src/T.vue': '<template><a/><b/></template>\n<script setup lang="ts">\nconst n: number = 1\nawait fetch("/api/vue", { method: "PATCH" })\n</script>\n',
    'index.html': '<p>\n<script>fetch("/api/boot?token=CANARY&lang=en",{method:"PUT"})</script><script type="application/json">{"a":</script>',
    'node_modules/x/i.js': 'fetch("/api/dependency")',
    'logo.svg': '<svg/>',
    'app.js.map': json.dumps({'sources': ['webpack://a/./src/only.ts'], 'sourcesContent': ['fetch("/api/original")'], 'mappings': ''}),
}


def write(root, files):
    for name, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(root, name)) or root, exist_ok=True)
        with open(os.path.join(root, name), 'wb') as f:
            f.write(text if isinstance(text, bytes) else text.encode('utf-8'))


class Tree(unittest.TestCase):
    def tree(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        write(tmp.name, files)
        return tmp.name


@unittest.skipUnless(sidecar_available()[0], 'value-flow sidecar not installed')
class Inventory(Tree):
    def ops(self, inv):
        return {(o['base'], o['method'], o['path']) for o in inv['operations']}

    def test_operations(self):
        with patch.object(socket.socket, 'connect', side_effect=AssertionError('network')):
            inv = inventory.build(self.tree(APP))
        self.assertEqual(inv['completion'], {'state': 'complete', 'reasons': []})
        here = 'same-origin'
        self.assertEqual(self.ops(inv), {
            ('{API_URL}', 'GET', '/tasks/{}'), (here, 'GET', '/api/ping'), (here, 'POST', '/api/items/'),
            (here, None, '/api/save'), (here, 'PATCH', '/api/vue'), (here, 'PUT', '/api/boot')})
        self.assertNotIn('CANARY', json.dumps(inv))
        self.assertEqual(inv['counts']['service_unknown'], 6)
        status = {f['path']: f.get('reason') for f in inv['files']}
        self.assertEqual(status['node_modules/'], 'dependency or VCS directory')
        self.assertEqual(status['app.js.map'], 'source maps withheld')
        line = {o['path']: [e['line'] for e in o['evidence'] if e['line']] for o in inv['operations']}
        self.assertEqual((line['/api/vue'], line['/api/boot']), ([4], [2]))

    def test_services_and_maps(self):
        inv = inventory.build(self.tree(APP), {'same-origin': 'api', '{API_URL}': {'service': 'api', 'prefix': '/api/v1'}}, maps='embedded')
        self.assertIn(('same-origin', 'GET', '/api/original'), self.ops(inv))
        self.assertIn(('{API_URL}', 'GET', '/api/v1/tasks/{}'), self.ops(inv))
        self.assertEqual(inv['counts']['service_unknown'], 0)

    def test_incomplete_and_empty_are_not_zero(self):
        self.assertEqual(inventory.build(self.tree({'a.txt': 'x'}))['completion']['state'], 'failed')
        inv = inventory.build(self.tree({'ok.js': 'fetch("/api/a")', 'bad.js': b'\xff\xfe\x00fetch', 'worse.js': 'fetch("/api/b" ((('}))
        self.assertEqual(inv['completion']['state'], 'partial')
        self.assertEqual(len(inv['completion']['reasons']), 2)

    def test_same_result_for_any_hash_seed_and_no_overwrite(self):
        root, digests = self.tree(APP), set()
        out = self.tree({})
        for seed in ('1', '7'):
            path = os.path.join(out, seed + '.json')
            cmd = [sys.executable, os.path.join(ROOT, 'tools', 'inventory.py'), root, '--out', path]
            env = {**os.environ, 'PYTHONHASHSEED': seed, 'SHADOW_VF_CACHE': 'off'}
            subprocess.run(cmd, env=env, check=True, capture_output=True)
            with open(path, encoding='utf-8') as f:
                digests.add(json.load(f)['result_sha256'])
        self.assertEqual(len(digests), 1)
        self.assertNotEqual(subprocess.run(cmd, env=env, capture_output=True).returncode, 0)


class LiteralCheck(Tree):
    def classes(self, files, *spellings):
        ops, _ = literal_check.check([{'id': str(i), 'spellings': [s]} for i, s in enumerate(spellings)], self.tree(files))
        return [(o['class'], o['places']) for o in ops]

    def test_forms_of_a_path_with_values(self):
        for code in ('`/tasks/${id}/notes`', '"/tasks/"+e+"/notes"', '"/tasks/".concat(e,"/notes")', '"/tasks/:id/notes"', '"/tasks/{id}/notes"'):
            self.assertEqual(self.classes({'a.js': f'g({code})'}, '/tasks/{id}/notes'), [('full', ['code'])], code)
        for code in ('`/tasks/${id}`', '"/tasks/"+e', '"/tasks/".concat(e)'):
            self.assertEqual(self.classes({'a.js': f'g({code})'}, '/tasks/{id}')[0][0], 'full', code)

    def test_boundaries(self):
        code = {'a.js': 'g("/api/tasks/");g("/api/tasksets");g("/x/api/tasks")'}
        self.assertEqual(self.classes(code, '/api/tasks', '/api/tasks/', '/api/Tasksets'),
                         [('fragments', []), ('full', ['code']), ('absent', [])])

    def test_places_and_fragments(self):
        files = {'a.js': 'var u="http://x";/* "/api/old" */ var r=/["/]/; f("/api/new") // "/api/gone"\n',
                 'a.js.map': json.dumps({'sources': ['s.ts'], 'sourcesContent': ['f("/api/src")']}),
                 'b.js': 'k={a:"/pets/",b:"/shots"}'}
        self.assertEqual(self.classes(files, '/api/old', '/api/new', '/api/gone', '/api/src', '/pets/{id}/shots', '/none'),
                         [('full', ['comment']), ('full', ['code']), ('full', ['comment']), ('full', ['embedded_original']),
                          ('fragments', []), ('absent', [])])

    def test_shares_nothing_with_the_scanner(self):
        with open(literal_check.__file__, encoding='utf-8') as f:
            tree = ast.parse(f.read())
        names = {a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        names |= {n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertLessEqual(names, sys.stdlib_module_names)


def op(method, path, base='same-origin', service='api'):
    return {'method': method, 'path': path, 'base': base, 'service': service, 'certainty': 'call'}


def inv(*ops, state='complete'):
    return {'operations': list(ops), 'non_http': [], 'completion': {'state': state, 'reasons': ['x']}}


class DiffRules(unittest.TestCase):
    def test_unknown_method_is_never_get(self):
        d = diff_reports.diff(inv(op(None, '/a'), op('GET', '/b')), inv(op('GET', '/a'), op(None, '/b'), op(None, '/c')))
        self.assertEqual((d['added'], d['removed']), (['? [api] /c'], []))
        self.assertEqual(len(d['uncertain']), 2 + 2)
        d = diff_reports.diff({'endpoints': [{'endpoint': 'http://h/a', 'method': 'GET', 'method_inferred': True}]},
                              {'endpoints': [{'endpoint': 'http://h/a', 'method': 'POST'}]})
        self.assertEqual((d['added'], d['removed']), ([], []))

    def test_services_case_and_slash_are_kept_apart(self):
        d = diff_reports.diff(inv(op('GET', '/a'), op('GET', '/b/')), inv(op('GET', '/a', service='billing'), op('GET', '/b'), op('GET', '/B/')))
        self.assertEqual((len(d['added']), len(d['removed'])), (3, 2))
        meta = {'scan_metadata': {'target': 'https://stg.test'}}
        d = diff_reports.diff({**meta, 'endpoints': [{'endpoint': 'https://stg.test/a', 'method': 'GET'}]},
                              {'scan_metadata': {'target': 'https://www.test'}, 'endpoints': [
                                  {'endpoint': 'https://www.test/a', 'method': 'GET'}, {'endpoint': 'https://pay.test/a', 'method': 'GET'}]})
        self.assertEqual((d['added'], d['removed']), (['GET pay.test/a'], []))

    def test_incomplete_side_is_not_comparable(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name, r in (('o', inv(op('GET', '/a'))), ('n', inv(state='partial'))):
                paths.append(os.path.join(tmp, name))
                with open(paths[-1], 'w', encoding='utf-8') as f:
                    json.dump(r, f)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(diff_reports.main(paths), 2)
                self.assertEqual(diff_reports.main([paths[0], paths[0]]), 0)


if __name__ == '__main__':
    unittest.main()
