"""Offline controls for the accuracy and safety of research reports."""
import json
import tempfile
import unittest
from unittest.mock import Mock, patch

from shadow_scanner import config
from shadow_scanner.core.evidence import evidence_kind
from shadow_scanner.core.http_client import BudgetExceeded, HttpClient
from shadow_scanner.core.scope import Scope
from shadow_scanner.core.scoring import BayesianConfidenceScorer as Scorer
from shadow_scanner.discovery.sourcemaps import SourceMapEngine
from shadow_scanner.reporting.report import _build_report, _collect_security_findings
from shadow_scanner.static.analyzer import EnhancedStaticAnalyzer

BASE = 'https://app.example.test'
URL = BASE + '/api/items'


class Integrity(unittest.TestCase):
    def setUp(self):
        self.an = EnhancedStaticAnalyzer(None, BASE)

    def test_method_isolation(self):
        for reverse in (True, False):
            an = EnhancedStaticAnalyzer(None, BASE)
            observations = [('GET', 'DYNAMIC_XHR_INTERCEPT', 'VERIFIED_API'),
                            ('POST', 'OPENAPI_SPEC', 'OPENAPI_ENDPOINT')]
            for method, typ, category in observations[::(-1 if reverse else 1)]:
                an.add_endpoint(URL, method, [], typ, 'fixture', category, 90)
            rows = {r['method']: r for r in an.materialize()}
            self.assertEqual(rows['GET']['classification'], 'VERIFIED_API')
            self.assertEqual(rows['POST']['origin']['evidence_kinds'], ['spec'])
            self.assertEqual(rows['POST']['type'], 'OPENAPI_SPEC')
            self.assertLess(rows['POST']['confidence_score'], 100)
            self.assertEqual(Scorer.tier_statistics(list(rows.values()), {(URL, 'GET')})['totals']['true_positives'], 1)
            with self.assertRaises(ValueError):
                Scorer.tier_statistics(list(rows.values()), {URL})

    def test_attempt_is_not_a_network_event(self):
        for typ in ['RUNTIME_FETCH', 'RUNTIME_XHR', 'RUNTIME_NEW', 'WEBSOCKET_DYNAMIC']:
            self.assertNotEqual(evidence_kind(typ), 'runtime')
            self.assertLess(Scorer.score(URL, typ, False)[0], 100)

    def test_tiers_and_evidence(self):
        for i in range(25):
            self.an.add_endpoint(URL, 'GET', [], 'FETCH_API', f'{i}.ts', 'BACKEND_API', 90)
        row, = self.an.materialize()
        self.assertEqual(len(row['evidence']), 25)
        self.assertIn(row['score_band'], Scorer.tier_statistics([row])['tiers'])
        self.an.endpoints[0]['evidence'].reverse()
        self.assertEqual(self.an.materialize(), [row])

    def test_late_input_respects_disabled_extractors(self):
        with patch.object(config, 'DISABLED_EXTRACTORS', {'rpc_patterns'}), \
                patch.object(self.an.rpc_extractor, 'extract_rpc_patterns', return_value=[]) as rpc:
            self.an.analyze_code_from_dynamic('const x = 1', 'late.ts')
            rpc.assert_not_called()

    def test_no_secret_or_phantom_browser_run(self):
        marker = 'Bearer SyntheticSecretExample'
        self.an._header_extractor.extract_live_headers({'Authorization': marker}, 'fixture', 'client_set')
        headers, findings = _collect_security_findings([], self.an)
        with patch('shadow_scanner.reporting.report.PLAYWRIGHT_AVAILABLE', True):
            report = _build_report(BASE, [], [], None, {}, [], findings, headers, None, None, [])
        self.assertNotIn(marker, json.dumps(report))
        self.assertFalse(report['scan_metadata']['dynamic_phase']['ran'])

    def test_attempts_charged(self):
        session = Mock()
        session.get.return_value = Mock(status_code=503, content=b'')
        client = HttpClient(session, max_requests=1, rate_limiter=Mock())
        with self.assertRaises(BudgetExceeded):
            client.get(BASE)
        self.assertEqual(session.get.call_count, 1)

    def test_unrelated_origin(self):
        scope = Scope('https://app.alpha.co.uk', strict=True)
        self.assertFalse(scope.credentials_ok('https://app.beta.co.uk'))
        self.assertFalse(scope.credentials_ok('http://app.alpha.co.uk'))
        self.assertFalse(scope.allows('https://app.beta.co.uk'))

    def test_untrusted_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = SourceMapEngine(None, BASE, tmp)
            for name in ('../outside.ts', 'src/../../x.ts', r'..\outside.ts', r'\absolute.ts'):
                self.assertIsNone(engine._sanitize_source_path(name))
            self.assertEqual(engine._sanitize_source_path('webpack://app/./src/main.ts'), 'src/main.ts')
