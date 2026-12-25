// Parsing and per-file indexing. One Unit per input file.
import { parse } from '@babel/parser';
import _traverse from '@babel/traverse';
import { traverseFast } from '@babel/types';
import { aliasesOf, takenAs } from './callers.js';
import { deobfuscate } from './deobf.js';

const traverse = _traverse.default ?? _traverse;

const BASE_PLUGINS = ['decorators-legacy', 'importAttributes', 'explicitResourceManagement'];

export function normPath(id) {
  let s = String(id).replace(/\\/g, '/').split('?')[0].split('#')[0];
  s = s.replace(/^[a-z]+:\/\/[^/]*/i, ''); // scheme://host
  return ('/' + s).replace(/\/+/g, '/');
}

function pluginSets(id) {
  const ext = (normPath(id).match(/\.([a-z0-9]+)$/i) || [])[1]?.toLowerCase();
  if (ext === 'vue' || ext === 'svelte') return [['typescript'], ['typescript', 'jsx']];
  if (ext === 'ts' || ext === 'mts' || ext === 'cts') return [['typescript'], ['jsx']];
  if (ext === 'tsx') return [['typescript', 'jsx'], ['jsx']];
  // plain JS (bundles, JSX): try JS+JSX first, then TypeScript syntax
  return [['jsx'], ['typescript', 'jsx'], ['flow', 'jsx']];
}

// Vue / Svelte components: keep the <script> bodies, blank out the rest (positions stay valid).
export function scriptsOnly(code) {
  const blank = (s) => s.replace(/[^\r\n]/g, ' ');
  let out = '';
  let end = 0;
  for (const m of code.matchAll(/(<script\b[^>]*>)([\s\S]*?)<\/script\s*>/gi)) {
    const start = m.index + m[1].length;
    out += blank(code.slice(end, start)) + m[2];
    end = start + m[2].length;
  }
  return out + blank(code.slice(end));
}

export function parseSource(id, code) {
  let error = null;
  for (const plugins of pluginSets(id)) {
    try {
      return parse(code, {
        sourceType: 'unambiguous',
        plugins: [...BASE_PLUGINS, ...plugins],
        errorRecovery: true,
        attachComment: false,
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
        allowImportExportEverywhere: true,
        allowSuperOutsideMethod: true,
        allowUndeclaredExports: true,
      });
    } catch (e) {
      error ??= e; // the first syntax tried is the file's own
    }
  }
  throw error;
}

// `enum P { V3 = "/v3" }` is read as `var P = { V3: "/v3" }`: Babel does not bind an enum's name. `var`, because an
// enum may be declared in parts. A member without a value is the previous one plus one.
function enumsToObjects(ast) {
  traverseFast(ast, (node) => {
    if (node.type !== 'TSEnumDeclaration') return;
    const { start, end, id, body } = node;
    let next = 0;
    const properties = body.members.map((m) => {
      const at = { start: m.start, end: m.end };
      const value = m.initializer ?? (next === null ? { type: 'Identifier', name: 'undefined', ...at } : { type: 'NumericLiteral', value: next, ...at });
      next = value.type === 'NumericLiteral' ? value.value + 1 : null;
      return { type: 'ObjectProperty', key: m.id, value, computed: false, shorthand: false, ...at };
    });
    for (const k of Object.keys(node)) delete node[k];
    Object.assign(node, { type: 'VariableDeclaration', kind: 'var', start, end, declarations: [
      { type: 'VariableDeclarator', id, init: { type: 'ObjectExpression', properties, start: body.start, end: body.end }, start, end }] });
  });
}

// Babel keeps a path object for every node it visited, about three quarters of the memory of a large bundle.
// path.get() makes them again when needed, so only those leading to a scope stay: Babel would build a second scope
// for a function whose path had been replaced. `_store` is Babel's own field; without it nothing is dropped.
function dropUnusedPaths(path) {
  for (const [node, child] of path._store ?? []) {
    child.context = null;
    if (!dropUnusedPaths(child) && !child.isScope()) path._store.delete(node);
  }
  if (path._store && !path._store.size) path._store = null; // an empty Map is 200 bytes
  return !!path._store;
}

export class Unit {
  constructor(id, code) {
    this.id = id;
    this.norm = normPath(id);
    this.code = /\.(vue|svelte)$/i.test(this.norm) ? scriptsOnly(code) : code;
    this.ast = null;
    this.program = null;
    this.calls = []; // CallExpression / OptionalCallExpression / NewExpression paths
    this.assigns = []; // AssignmentExpression paths
    this.functions = [];
    this.classes = [];
    this.returns = new Map(); // function node -> its ReturnStatement paths
    this.aliases = new Map(); // a variable's identifier position -> its other names (callers.js)
    this.taken = []; // const { request: q } = x -> { from: 'request', start, name: 'q' }
    this.exported = new Set(); // positions of variables declared by an `export` statement
    this.tables = []; // webpack module tables (filled by modules.js)
    this.error = null;
  }

  parse() {
    try {
      this.ast = parseSource(this.id, this.code);
      enumsToObjects(this.ast);
    } catch (e) {
      this.error = `${e.name}: ${String(e.message).slice(0, 160)}`;
      return false;
    }
    const unit = this;
    this.deobf = null;
    try {
      this.deobf = deobfuscate(this.ast, this.code);
      if (this.deobf.replaced) traverse.cache.clear();
    } catch (e) {
      this.deobf = { error: String(e.message || e).slice(0, 160) };
    }
    try {
      this.ast.comments = null;
      traverse(this.ast, {
        enter({ node }) {
          node.loc = undefined; // three objects per node; loc() counts lines instead
          if (node.extra) node.extra = undefined;
        },
        Program(path) {
          unit.program = path;
        },
        CallExpression(path) {
          unit.calls.push(path);
        },
        OptionalCallExpression(path) {
          unit.calls.push(path);
        },
        NewExpression(path) {
          unit.calls.push(path);
        },
        AssignmentExpression(path) {
          unit.assigns.push(path);
        },
        Function(path) {
          unit.functions.push(path);
        },
        Class(path) {
          unit.classes.push(path);
        },
        ReturnStatement(path) {
          const fn = path.getFunctionParent()?.node;
          if (!fn || !path.node.argument) return;
          if (!unit.returns.has(fn)) unit.returns.set(fn, []);
          unit.returns.get(fn).push(path);
        },
        Scope({ scope }) {
          for (const name in scope.bindings) {
            const b = scope.bindings[name];
            const also = aliasesOf(b);
            if (also.length) unit.aliases.set(b.identifier.start, also);
            const d = b.path.isVariableDeclarator() ? b.path.parentPath : b.path;
            if (d.parentPath?.isExportNamedDeclaration()) unit.exported.add(b.identifier.start);
            if (d.parentPath?.isExportDefaultDeclaration()) unit.aliases.set(b.identifier.start, [...also, { exported: 'default' }]);
            const from = takenAs(b);
            if (from !== null) unit.taken.push({ from, start: b.identifier.start, name });
            b.referencePaths = [];
          }
        },
      });
      this.trim();
    } catch (e) {
      this.error = `traverse ${e.name}: ${String(e.message).slice(0, 160)}`;
      return false;
    }
    return true;
  }

  // forget the paths evaluation has made since; only between two request calls
  trim() {
    dropUnusedPaths(this.program);
  }

  key(node) {
    return `${this.id}@${node.start}`;
  }
  // the assignments and plain calls inside a node, in source order
  within(node) {
    if (!this._ordered) this._ordered = [...this.assigns, ...this.calls.filter((c) => c.node.type === 'CallExpression')].sort((a, b) => a.node.start - b.node.start);
    const all = this._ordered;
    let lo = 0;
    let hi = all.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (all[mid].node.start < node.start) lo = mid + 1;
      else hi = mid;
    }
    const out = [];
    for (; lo < all.length && all[lo].node.start < node.end; lo++) out.push(all[lo]);
    return out;
  }
  loc(node) {
    if (node.start == null) return { line: 0, col: 0 }; // made by the de-obfuscation
    if (!this.lineStarts) {
      this.lineStarts = [0];
      for (const m of this.code.matchAll(/\r\n|[\n\r\u2028\u2029]/g)) this.lineStarts.push(m.index + m[0].length);
    }
    let lo = 0;
    let hi = this.lineStarts.length;
    while (hi - lo > 1) {
      const mid = (lo + hi) >> 1;
      if (this.lineStarts[mid] <= node.start) lo = mid;
      else hi = mid;
    }
    return { line: lo + 1, col: node.start - this.lineStarts[lo] };
  }
}
