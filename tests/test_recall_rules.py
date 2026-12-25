"""Spelling and file-name rules that used to drop, or mislabel, real requests. Offline."""
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from shadow_scanner import config
from shadow_scanner.config import is_low_value_js
from shadow_scanner.core import run_meta
from shadow_scanner.core.scoring import LibraryFingerprint
from shadow_scanner.static.analyzer import EnhancedStaticAnalyzer
from shadow_scanner.static.valueflow import sidecar_available

BASE = 'https://app.example.test'


def analyze(code, source='app.js', value_flow=False):
    an = EnhancedStaticAnalyzer(None, BASE)
    an.analyze_code_from_dynamic(code, source)
    if value_flow:
        an.run_extractor('value_flow', an.run_value_flow)
    return an


def rows(an):
    return {(None if r['method_inferred'] else r['method'], r['endpoint'].replace(BASE, '')) for r in an.materialize()}


class RecallRules(unittest.TestCase):
    def test_resource_names_that_contain_a_noise_word(self):
        code = ''.join(f'fetch("/api/{p}",{{method:"POST"}});' for p in ('timesheets', 'couriers', 'location_property'))
        self.assertEqual(rows(analyze(code)), {('POST', '/api/timesheets'), ('POST', '/api/couriers'), ('POST', '/api/location_property')})

    def test_application_files_are_not_skipped_or_called_vendor(self):
        for name in ('main-es2015.4f3a.js', 'main-es5.js', 'https://babel.example.test/app.js', 'src/models/zone.js', 'src/babelfish.ts'):
            self.assertFalse(is_low_value_js(name), name)
        for name in ('polyfills-es5.1a.js', 'https://cdn.test/npm/core-js/3/min.js', 'static/polyfills.js', '/zone.js/dist/zone.js'):
            self.assertTrue(is_low_value_js(name), name)
        for name in ('assets/index-1a2b3c4d5e.js', 'src/views/Task.vue', 'js/chunk-2d0a.js', 'app.min.js', 'src/reactions/api.ts',
                     'https://angular.example.test/main.4f3a9b7c.js', 'assets/sales-chart.js'):
            self.assertFalse(LibraryFingerprint.is_vendor(name), name)
        for name in ('node_modules/axios/index.js', 'static/js/vendors~main.js', 'js/chunk-vendors.js', 'lib/jquery-3.7.min.js', 'npm.react-dom.1a2b.js'):
            self.assertTrue(LibraryFingerprint.is_vendor(name), name)

    def test_method_comes_from_the_call_itself(self):
        an = analyze('fetch("/api/aa", opts)\nfetch("/api/bb")\nfetch("/api/cc", {method: "PUT"})\nfetch("/api/dd", {method: verb})\n'
                     'fetch("/api/ee", {headers: {}})\nconst nav = {path: "/api/ff", load: () => fetch("/api/gg", {method: "DELETE"})}')
        self.assertEqual(rows(an), {(None, '/api/aa'), ('GET', '/api/bb'), ('PUT', '/api/cc'), (None, '/api/dd'), ('GET', '/api/ee'),
                                    (None, '/api/ff'), ('DELETE', '/api/gg')})

    def test_router_links_are_not_requests(self):
        self.assertEqual(rows(analyze('const t = `<a routerLink="/users">u</a><Link to="/admin">a</Link>`')), set())

    @unittest.skipUnless(sidecar_available()[0], 'value-flow sidecar not installed')
    def test_a_real_call_is_not_judged_by_its_spelling(self):
        an = analyze('fetch("/login",{method:"POST"});fetch("/api/v2/x",{method:"DELETE"});fetch("/webpack/stats")', value_flow=True)
        self.assertLessEqual({('POST', '/login'), ('DELETE', '/api/v2/x'), ('GET', '/webpack/stats')}, rows(an))

    @unittest.skipUnless(sidecar_available()[0], 'value-flow sidecar not installed')
    def test_dropped_calls_are_listed_with_a_reason(self):
        an = analyze('client.get("/settings")', value_flow=True)
        self.assertEqual([(r['url'], r['reason']) for r in an.value_flow_stats['rejected']], [('/settings', 'spelling')])
        self.assertGreaterEqual(an.rejected['spelling'], 1)

    def test_ablations_change_the_configuration_hash(self):
        before = run_meta.config_hash(config)
        with patch.object(config, 'DISABLED_EXTRACTORS', {'value_flow'}):
            self.assertNotEqual(run_meta.config_hash(config), before)
        self.assertEqual(run_meta.config_hash(config), before)
        self.assertEqual(len(run_meta.scanner_version_info()['source_sha256']), 64)
        self.assertEqual(run_meta.redact_args(SimpleNamespace(password='x'))['password'], run_meta.REDACTED)

    def test_a_word_list_does_not_hang_the_patterns(self):
        words = ''.join(f'Aword{i % 7}x' for i in range(60_000))         # zxcvbn ships one of 470,000 characters
        code = f'var w="{words}";fetch("/api/words")'
        t0 = time.time()
        an = analyze(code)
        self.assertLess(time.time() - t0, 5)
        self.assertEqual(rows(an), {('GET', '/api/words')})
        self.assertEqual(an.code_corpus['app.js'], code)                 # the parser still gets the original

    @unittest.skipUnless(sidecar_available()[0], 'sidecar not installed')
    def test_an_early_start_changes_nothing(self):
        def run(early):
            an = EnhancedStaticAnalyzer(None, BASE)
            if early is not None:
                an.start_value_flow(early)
            an.analyze_code_from_dynamic('fetch("/api/one")', 'a.js')
            an.run_extractor('value_flow', an.run_value_flow)
            return rows(an), an.value_flow_stats['input_files'], an.value_flow_stats['findings']
        plain = run(None)
        self.assertEqual(run({'a.js': 'fetch("/api/one")'}), plain)
        self.assertEqual(run({'a.js': 'fetch("/api/other")'}), plain)    # started on something else: not used


if __name__ == '__main__':
    unittest.main()
