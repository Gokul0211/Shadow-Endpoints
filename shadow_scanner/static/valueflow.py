"""
URL value-flow analysis (the Babel-based sidecar in refactored/analysis/).

The scanner hands the sidecar every piece of client code it has fetched (bundles
and source-map sources); the sidecar parses them with Babel (TypeScript, JSX,
modern syntax), builds the module graph and evaluates the URL given to every
HTTP sink as a set of templates with typed holes (see analysis/src/*.js and
vibe/scanner-plan.md, Phase C). Each finding becomes one evidence item of type
VALUEFLOW_SINK carrying the sink kind, the call chain through wrapper functions
and the classes of unresolved pieces.

If Node or the Babel packages are missing the extractor logs one warning and
does nothing; the rest of the scanner is unaffected.
"""
import functools
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

from shadow_scanner import config
from shadow_scanner.config import logger
from shadow_scanner.core import diagnostics
from shadow_scanner.core.http_client import mask_url

# the sidecar lives next to the package (refactored/analysis); SHADOW_ANALYSIS_DIR overrides it
# (needed when the package is pip-installed, e.g. in the Docker image)
ANALYSIS_DIR = os.environ.get('SHADOW_ANALYSIS_DIR') or os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'analysis')
# sidecar counters that mean something was not followed to the end
CUTOFFS = ('timedOut', 'depthCutoffs', 'siteCutoffs', 'workCutoffs', 'errors')
MAX_FILE_BYTES = 6_000_000
MAX_TOTAL_BYTES = 120_000_000
TIMEOUT_SECONDS = 900
TIME_BUDGET_SECONDS = 600     # the sidecar stops analysing after this and reports stats.timedOut


def sidecar_available():
    """(ok, reason). Needs `node` on PATH and `npm ci` run once in refactored/analysis."""
    if not shutil.which('node'):
        return False, 'node is not on PATH'
    if not os.path.isfile(os.path.join(ANALYSIS_DIR, 'node_modules', '@babel', 'parser', 'package.json')):
        return False, f'Babel is not installed (run `npm ci` in {ANALYSIS_DIR})'
    return True, ''


@functools.lru_cache(maxsize=1)
def _node_version():
    return subprocess.run(['node', '--version'], capture_output=True, text=True, timeout=30).stdout.strip()


def _version_hash():
    """Hash of the sidecar sources, its locked dependencies and Node: a cached result is valid only for the
    code that produced it."""
    h = hashlib.sha256(_node_version().encode())
    lock = os.path.join(ANALYSIS_DIR, 'package-lock.json')
    if os.path.isfile(lock):
        with open(lock, 'rb') as f:
            h.update(f.read())
    src = os.path.join(ANALYSIS_DIR, 'src')
    for name in sorted(os.listdir(src)):
        with open(os.path.join(src, name), 'rb') as f:
            h.update(name.encode() + f.read())
    return h.hexdigest()[:16]


def _cache_path(payload):
    """Results are cached by content (set SHADOW_VF_CACHE=off to disable, or to a directory to relocate)."""
    where = os.environ.get('SHADOW_VF_CACHE', '')
    if where.lower() == 'off':
        return None
    root = where or os.path.join(tempfile.gettempdir(), 'shadow_vf_cache')
    key = hashlib.sha256(_version_hash().encode() + payload.encode('utf-8')).hexdigest()[:32]
    return os.path.join(root, key + '.json')


def analyze_corpus(files):
    """Run the sidecar on [{'id': label, 'code': text}]. Returns its JSON result."""
    ok, why = sidecar_available()
    if not ok:
        raise RuntimeError(why)
    payload = json.dumps({'files': files, 'options': {'maxFileBytes': MAX_FILE_BYTES,
                                                      'timeBudgetSeconds': TIME_BUDGET_SECONDS}})
    cache = _cache_path(payload)
    if cache and os.path.isfile(cache):
        with open(cache, encoding='utf-8') as f:
            result = json.load(f)
        result['stats']['cached'] = True
        return result
    # a ceiling, not a reservation: Node's default (2.3 GB on an 8 GB computer) is just short for a 50 MB build
    heap = [] if 'max-old-space-size' in os.environ.get('NODE_OPTIONS', '') else ['--max-old-space-size=4096']
    proc = subprocess.run(
        ['node', *heap, os.path.join('src', 'cli.js')], input=payload.encode('utf-8'),
        capture_output=True, cwd=ANALYSIS_DIR, timeout=TIMEOUT_SECONDS)
    if proc.returncode != 0:
        err = proc.stderr.decode('utf-8', 'replace')
        if 'heap out of memory' in err:
            raise RuntimeError(f'out of memory on {len(payload) / 1e6:.0f} MB of code; '
                               'give Node more with NODE_OPTIONS=--max-old-space-size=<MB>')
        raise RuntimeError(err[:500])
    result = json.loads(proc.stdout.decode('utf-8'))
    if cache and not result['stats'].get('timedOut'):
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        with open(cache, 'w', encoding='utf-8') as f:
            json.dump(result, f)
    return result


def _select(corpus):
    """(files for the sidecar in label order, bytes left out because of MAX_TOTAL_BYTES)"""
    files, total, skipped = [], 0, 0
    for label in sorted(corpus):
        code = corpus[label]
        size = len(code.encode('utf-8'))
        if skipped or total + size > MAX_TOTAL_BYTES:
            skipped += size
            continue
        total += size
        files.append({'id': label, 'code': code})
    return files, skipped


class ValueFlowMixin:
    """EnhancedStaticAnalyzer.run_value_flow(): feed the corpus to the sidecar, record the findings."""

    def start_value_flow(self, corpus):
        """For a corpus known up front: let the sidecar work while the text extractors run. run_value_flow() uses
        the result if the corpus turned out to be this one."""
        if corpus and config.extractor_enabled('value_flow') and sidecar_available()[0]:
            pool = ThreadPoolExecutor(max_workers=1)
            self._vf_early = dict(corpus), pool.submit(analyze_corpus, _select(corpus)[0])
            pool.shutdown(wait=False)

    def run_value_flow(self):
        corpus = getattr(self, 'code_corpus', {})
        state = self.__dict__.setdefault('_vf_state', {'inputs': {}, 'keys': set(), 'warned': False,
                                                      'runs': 0, 'accepted': 0, 'rejected': []})
        inputs = {k: hashlib.sha256(v.encode('utf-8')).digest() for k, v in corpus.items()}
        if state['runs'] and inputs == state['inputs']:
            return 0
        if any(inputs.get(k) != digest for k, digest in state['inputs'].items()):
            # Evidence from a previous build cannot safely be carried into this one.
            self.value_flow_stats.update(partial=True, failed='corpus replaced, start a fresh analyzer')
            return 0
        ok, why = sidecar_available()
        if not ok:
            if not state['warned']:
                logger.warning(f'[value_flow] skipped: {why}')
                state['warned'] = True
            self.value_flow_stats = {'skipped': why}
            return 0
        files, skipped = _select(corpus)
        early = self.__dict__.pop('_vf_early', None)
        try:
            result = early[1].result() if early and early[0] == corpus else analyze_corpus(files)
        except Exception as exc:
            logger.warning(f'[value_flow] sidecar failed: {type(exc).__name__}: {str(exc)[:200]}')
            diagnostics.swallowed(__name__, exc)
            self.value_flow_stats = {'failed': str(exc)[:200]}
            return 0
        state['inputs'] = inputs
        state['runs'] += 1
        added = 0
        for f in result['findings']:
            key = (f['file'], f['line'], f['col'], f['url'], f['method'], f.get('base'))
            if key in state['keys']:
                continue
            state['keys'].add(key)
            if self._record_value_flow(f):
                added += 1
            else:
                state['rejected'].append({'file': f['file'], 'line': f['line'], 'method': f['method'],
                                          'url': mask_url(f['url']), 'reason': self._last_rejection})
        stats = dict(result['stats'])
        stats['parse_errors'] = result['errors'][:20]
        state['accepted'] += added
        stats['received'] = len(state['keys'])
        stats['recorded'] = state['accepted']
        stats['rejected'] = state['rejected']
        stats['input_files'] = len(corpus)
        stats['corpus_skipped_files'] = len(corpus) - len(files)
        stats['corpus_skipped_bytes'] = skipped
        stats['partial'] = bool(skipped or result['errors'] or any(stats.get(k) for k in CUTOFFS))
        stats['runs'] = state['runs']
        self.value_flow_stats = stats
        print(f"  [value_flow] {stats['parsed']}/{stats['files']} files parsed, "
              f"{stats['sinks']} sinks, {stats['findings']} findings, {added} accepted sightings")
        return added

    def _graphql_endpoint(self):
        """The GraphQL endpoint operations declared in the code belong to: one a source map or the
        introspection step already named, else <target>/graphql."""
        known = sorted(getattr(self, 'sourcemap_gql_endpoints', set()))
        if known:
            return known[0]
        for e in self.endpoints:
            if e.get('classification') == 'GRAPHQL_API' and '#' not in e['endpoint'] and e['endpoint'].rstrip('/').endswith('/graphql'):
                return e['endpoint'].rstrip('/')
        return self.base_url.rstrip('/') + '/graphql'

    def _record_value_flow(self, f):
        if f['kind'] == 'nextjs_route':
            # path derived from a file name by the framework's convention: inferred evidence
            return self.add_endpoint(self.normalizer.normalize(f['url']), f['method'] or 'REQUEST', [], 'NEXTJS_FILE_ROUTE',
                              f['file'], 'BACKEND_API', 78, evidence_extra={'detail': {'kind': 'nextjs_route', 'line': f['line']}})
        if f['kind'] == 'graphql_operation':
            detail = {k: f[k] for k in ('kind', 'line', 'col', 'graphql') if k in f}
            return self.add_endpoint(self._graphql_endpoint() + f['url'], 'GRAPHQL', [], 'VALUEFLOW_SINK', f['file'],
                              'GRAPHQL_API', 88, evidence_extra={'detail': detail})
        url = f['url']
        if not url.startswith(('http://', 'https://', 'ws://', 'wss://')):
            url = self.normalizer.normalize(url)
        method = f['method'] or 'REQUEST'          # REQUEST = unknown; the store treats it as a guess
        if f['kind'] == 'websocket':
            method, cls = 'WS', 'WEBSOCKET_ENDPOINT'
        else:
            cls = 'BACKEND_API'
        confidence = 90 if f['known'] and not (f['uncalled'] or f.get('depthCutoff')) else 82 if f['known'] else 70
        detail = {k: f[k] for k in ('kind', 'line', 'col', 'known', 'lib', 'via', 'holes', 'uncalled',
                                    'depthCutoff', 'widened', 'base', 'auth') if k in f}
        return self.add_endpoint(url, method, f.get('params') or [], 'VALUEFLOW_SINK', f['file'], cls, confidence,
                          evidence_extra={'detail': detail})
