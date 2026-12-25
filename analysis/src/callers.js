// Where a function may be called: every name it goes by (its own, `const q = r`, a property, an export under another
// name, an import under another name) and the calls that use one of those names. Names only: whoever asks checks
// that such a call really reaches the function.

const unwrap = (n) => {
  for (;;) {
    if (n.type === 'SequenceExpression') n = n.expressions.at(-1); // (0, i.request)(...)
    else if (n.type === 'TSNonNullExpression' || n.type === 'TSInstantiationExpression' || n.type === 'ParenthesizedExpression' || n.type === 'TSAsExpression') n = n.expression;
    else return n;
  }
};
const nameOf = (key, computed) => (key.type === 'Identifier' && !computed ? key.name : key.type === 'StringLiteral' ? key.value : key.type === 'PrivateName' ? '#' + key.id.name : null);
const memberName = (n) => nameOf(n.property, n.computed);

export function calleeName(call) {
  const c = unwrap(call.node.callee);
  if (c.type === 'Identifier') return c.name;
  return c.type === 'MemberExpression' || c.type === 'OptionalMemberExpression' ? memberName(c) : null;
}

// What else a variable's value is called, from the places that read it: { name } for a variable or property name,
// { start } for another variable of the same file (its identifier's position), { exported } for an export.
export function aliasesOf(binding) {
  const out = [];
  for (const path of binding.referencePaths) {
    const n = path.node;
    let p = path.parentPath;
    if (!p) continue;
    if (p.isExportSpecifier()) out.push({ exported: p.node.exported.name ?? p.node.exported.value });
    else if (p.isExportDefaultDeclaration()) out.push({ exported: 'default' });
    else if (p.isVariableDeclarator() && p.node.init === n && p.node.id.type === 'Identifier') out.push({ start: p.node.id.start, name: p.node.id.name });
    else if (p.isAssignmentExpression() && p.node.right === n) {
      const l = p.node.left;
      const b = l.type === 'Identifier' ? p.scope.getBinding(l.name) : null;
      if (b) out.push({ start: b.identifier.start, name: l.name });
      else if (l.type === 'MemberExpression') out.push({ name: memberName(l) });
    } else {
      // { key: r }, and a getter `key: () => r`, `key: function () { return r }`
      if (p.isReturnStatement()) p = p.getFunctionParent();
      if ((p?.isArrowFunctionExpression() && (p.node.body === n || p.node.body.type === 'BlockStatement')) || p?.isFunctionExpression()) {
        if (p.node.params.length) continue;
        p = p.parentPath;
      }
      if (!p?.isObjectProperty() || p.node.key === n && !p.node.shorthand) continue;
      let key = nameOf(p.node.key, p.node.computed);
      // Object.defineProperty(exports, "key", { get: () => r })
      const call = key === 'get' || key === 'value' ? p.parentPath?.parentPath : null;
      if (call?.isCallExpression() && calleeName(call) === 'defineProperty') key = call.node.arguments[1]?.value;
      out.push({ name: key });
    }
  }
  return out.filter((a) => a.exported || a.start !== undefined || typeof a.name === 'string');
}

// `const { request: q } = x`, `function f({ request: q })`: the property a variable is taken from
export function takenAs(binding) {
  const n = binding.path.node;
  const pattern = n.type === 'VariableDeclarator' ? n.id : n;
  if (pattern.type !== 'ObjectPattern') return null;
  const p = pattern.properties.find((x) => x.type === 'ObjectProperty' && (x.value === binding.identifier || x.value.left === binding.identifier));
  return p ? nameOf(p.key, p.computed) : null;
}

export class Callers {
  constructor(units, modules) {
    this.units = units;
    this.modules = modules;
    this.byName = new Map();
    this.byKey = new Map(); // function key -> path
    this.cache = new Map();
    this.taken = new Map();
    for (const u of units) {
      for (const t of u.taken) {
        if (!this.taken.has(t.from)) this.taken.set(t.from, []);
        this.taken.get(t.from).push({ unit: u, start: t.start, name: t.name });
      }
      for (const f of u.functions) this.byKey.set(u.key(f.node), f);
      for (const c of u.calls) {
        const n = calleeName(c);
        if (n === null) continue;
        const key = this._callKey(c, n, u);
        if (!this.byName.has(key)) this.byName.set(key, []);
        this.byName.get(key).push(c);
      }
    }
  }

  // `t(...)` calls the variable t of that place and no other t: in minified code hundreds of functions share a name.
  // A property or an undeclared global can be anyone's.
  _callKey(call, name, unit) {
    if (unwrap(call.node.callee).type !== 'Identifier') return name;
    const b = call.scope.getBinding(name);
    return b ? `${unit.id}\0${b.identifier.start}` : name;
  }

  // import and re-export statements by what they take: "unit \0 exported name"
  _indexImports() {
    this.imports = new Map();
    this.stars = new Map(); // unit -> units that `export *` it
    const add = (map, key, v) => { if (!map.has(key)) map.set(key, []); map.get(key).push(v); };
    for (const unit of this.units) {
      for (const st of unit.program?.node.body ?? []) {
        if (!st.source || !/^(Import|Export)/.test(st.type)) continue;
        const from = this.modules.resolve(st.source.value, unit);
        if (!from) continue;
        if (st.type === 'ExportAllDeclaration') { add(this.stars, from, unit); continue; }
        for (const sp of st.specifiers) {
          if (sp.type === 'ImportSpecifier') add(this.imports, from.id + '\0' + (sp.imported.name ?? sp.imported.value), { unit, start: sp.local.start, name: sp.local.name });
          else if (sp.type === 'ImportDefaultSpecifier') add(this.imports, from.id + '\0default', { unit, start: sp.local.start, name: sp.local.name });
          else if (sp.type === 'ExportSpecifier') add(this.imports, from.id + '\0' + (sp.local.name ?? sp.local.value), { unit, exported: sp.exported.name ?? sp.exported.value });
        }
      }
    }
  }

  names(fnPath) {
    const known = this.cache.get(fnPath.node);
    if (known) return known;
    if (!this.imports) this._indexImports();
    const unit = this.modules.unitOf(fnPath);
    const names = new Set();
    names.vars = new Set(); // the variables that hold it, as in _callKey
    const queue = [];
    const seen = new Set();
    const go = (e) => {
      const key = `${e.unit.id}\0${e.exported ?? ''}\0${e.start ?? ''}\0${e.name ?? ''}`;
      if (!seen.has(key)) { seen.add(key); queue.push(e); }
    };
    const n = fnPath.node;
    const p = fnPath.parentPath;
    if (n.id) go({ unit, start: n.id.start, name: n.id.name });
    if (n.key) go({ unit, name: nameOf(n.key, n.computed) });
    if (p?.isVariableDeclarator() && p.node.id.type === 'Identifier') go({ unit, start: p.node.id.start, name: p.node.id.name });
    if (p?.isObjectProperty() || p?.isClassProperty()) go({ unit, name: nameOf(p.node.key, p.node.computed) });
    if (p?.isAssignmentExpression() && p.node.right === n) {
      const l = p.node.left;
      if (l.type === 'MemberExpression') go({ unit, name: memberName(l) });
      else if (l.type === 'Identifier') go({ unit, start: p.scope.getBinding(l.name)?.identifier.start, name: l.name });
    }
    if (p?.isExportDefaultDeclaration()) go({ unit, exported: 'default' });
    for (const e of queue) {
      for (const t of this.taken.get(e.exported ?? e.name) ?? []) go(t);
      if (e.exported) {
        names.add(e.exported); // ns.request(...)
        for (const i of this.imports.get(e.unit.id + '\0' + e.exported) ?? []) go(i);
        if (e.exported !== 'default') for (const u of this.stars.get(e.unit) ?? []) go({ unit: u, exported: e.exported });
        continue;
      }
      if (typeof e.name === 'string') names.add(e.name);
      if (e.start === undefined) continue;
      names.vars.add(`${e.unit.id}\0${e.start}`);
      if (e.unit.exported.has(e.start)) go({ unit: e.unit, exported: e.name });
      for (const a of e.unit.aliases.get(e.start) ?? []) go({ unit: e.unit, ...a });
    }
    this.cache.set(fnPath.node, names);
    return names;
  }

  // calls that use one of the function's names, in a fixed order
  calls(fnPath) {
    const out = new Set();
    const names = this.names(fnPath);
    for (const name of [...names, ...names.vars]) for (const c of this.byName.get(name) ?? []) if (c.node.type !== 'NewExpression') out.add(c);
    return out;
  }
}
