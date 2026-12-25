// The HTTP method of a request whose verb sits in an options object: fetch(url, options), axios(config).
//
// The platform default (GET) is used only when the options are visible and carry no `method`. When they come
// from outside - a parameter, a spread of one - the answer is a hole that is filled at the wrapper's call
// sites; what is still a hole at the end is reported as an unknown method, never as GET.
//
// Such a hole is {cls: 'param', fn, idx, key, def}: property `key` of argument `idx` of function `fn` (the
// argument itself when key is null), or `def` when the caller leaves it out.
import { AV, hole } from './values.js';

const unknown = () => AV.unknown('method');
const paramHole = (v) => (v.t.map((t) => (t.length === 1 && t[0].k === 'hole' && t[0].cls === 'param' && t[0].idx >= 0 ? t[0] : null)).find(Boolean) ?? null);
const paramAV = (h, key, def) => AV.ofTemplate([hole('param', key || h.name, { fn: h.fn, idx: h.idx, key, def })]);
const keyName = (prop) => (prop.computed ? null : prop.key.name ?? prop.key.value ?? null);
const isUndefined = (p) => !p || !p.node || (p.isIdentifier() && p.node.name === 'undefined') ||
  (p.isUnaryExpression() && p.node.operator === 'void');

export class MethodReader {
  constructor(ev, fnByKey) {
    this.ev = ev;
    this.fnByKey = fnByKey;
  }

  // `key` of an options argument; `dflt` when the argument or the property is absent
  ofOptions(path, ctx, dflt, key = 'method') {
    if (isUndefined(path) || path.isNullLiteral()) return dflt;
    const rest = this.restOf(path);
    if (rest) return rest.names.has(key) ? dflt : this.ofOptions(rest.source, ctx, dflt, key);
    const v = this.ev.eval(path, ctx);
    const h = paramHole(v);
    const out = new AV();
    if (h) {
      const d = this.defaultOf(h);
      out.merge(paramAV(h, key, d ? this.ofOptions(d, this.ev.newCtx(), dflt, key) : dflt));
      if (path.isIdentifier()) return out; // the other values are the parameter's own default / type
    }
    // a string (the URL itself) carries no options
    for (const t of v.t) if (!(t.length === 1 && t[0] === h)) out.merge(t.some((p) => p.k === 'lit') ? dflt : unknown());
    for (const r of v.refs) out.merge(this.ofObject(r, ctx, dflt, key));
    return out.isEmpty ? unknown() : out;
  }

  ofObject(ref, ctx, dflt, key = 'method') {
    if (ref.kind !== 'obj') {
      const v = this.ev.getProp(ref, key, ctx);
      return v.isEmpty ? unknown() : v;
    }
    let cur = dflt;
    let own = false;
    for (const prop of ref.path.get('properties')) {
      if (prop.isSpreadElement()) cur = this.ofOptions(prop.get('argument'), ctx, cur, key);
      else if (keyName(prop.node) === key) {
        cur = prop.isObjectProperty() ? this.ofValue(prop.get('value'), ctx, dflt) : unknown();
        own = true;
      }
    }
    const writes = this.ev.objWrites(ref)?.get(key); // options.method = 'POST'
    if (!writes) return cur;
    const out = new AV();
    if (own) out.merge(cur);
    for (const w of writes) {
      const v = this.ev.once(w.node, () => this.ofValue(w, ctx, dflt));
      if (v) out.merge(v);
    }
    return out;
  }

  // the verb an expression evaluates to
  ofValue(path, ctx, dflt) {
    if (isUndefined(path)) return dflt;
    const n = path.node;
    if (n.type === 'LogicalExpression' && n.operator !== '&&') {
      const left = this.ofValue(path.get('left'), ctx, dflt);
      const right = this.ofValue(path.get('right'), ctx, dflt);
      const out = new AV();
      for (const t of left.t) {
        if (t.length === 1 && t[0].k === 'hole' && t[0].cls === 'param') out.addTemplate([{ ...t[0], def: right }]);
        else out.addTemplate(t);
      }
      return out.isEmpty ? unknown() : out;
    }
    if (n.type === 'ConditionalExpression') {
      return new AV().merge(this.ofValue(path.get('consequent'), ctx, dflt)).merge(this.ofValue(path.get('alternate'), ctx, dflt));
    }
    if (n.type === 'TSAsExpression' || n.type === 'TSNonNullExpression' || n.type === 'ParenthesizedExpression') {
      return this.ofValue(path.get('expression'), ctx, dflt);
    }
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && /^to(Locale)?(Upper|Lower)Case$/.test(n.callee.property.name)) {
      return this.ofValue(path.get('callee.object'), ctx, dflt);
    }
    if ((n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') && !n.computed) {
      const h = paramHole(this.ev.eval(path.get('object'), ctx));
      if (h) return paramAV(h, n.property.name, dflt);
    }
    if (n.type === 'Identifier') {
      const d = this.destructured(path, ctx, dflt);
      if (d) return d;
    }
    const v = this.ev.eval(path, ctx);
    const h = paramHole(v);
    if (h && n.type === 'Identifier') {
      const d = this.defaultOf(h);
      return paramAV(h, null, d ? this.ofValue(d, this.ev.newCtx(), dflt) : dflt);
    }
    return v.t.length ? v : unknown();
  }

  // function f(url, { method = 'GET' }) {...}   /   const { method = 'GET' } = options
  destructured(path, ctx, dflt) {
    const b = path.scope.getBinding(path.node.name);
    if (!b) return null;
    let p = b.path;
    while (p && p.listKey !== 'params' && !p.isVariableDeclarator() && !p.isFunction() && !p.isProgram()) p = p.parentPath;
    if (!p) return null;
    const inParams = p.listKey === 'params';
    if (!inParams && !p.isVariableDeclarator()) return null;
    let pattern = inParams ? p : p.get('id');
    if (pattern.isAssignmentPattern()) pattern = pattern.get('left');
    if (!pattern.isObjectPattern()) return null;
    for (const prop of pattern.get('properties')) {
      if (!prop.isObjectProperty()) continue;
      const v = prop.get('value');
      const id = v.isAssignmentPattern() ? v.get('left') : v;
      if (id.node !== b.identifier) continue;
      const key = keyName(prop.node);
      if (key === null) return unknown();
      const def = v.isAssignmentPattern() ? this.ofValue(v.get('right'), ctx, dflt) : dflt;
      if (!inParams) return this.ofOptions(p.get('init'), ctx, def, key);
      const fn = p.parentPath;
      return paramAV({ name: key, fn: this.ev.unitOf(fn).key(fn.node), idx: p.key }, key, def);
    }
    return null;
  }

  // const { a, ...rest } = source: the names taken out of `rest`, and its source
  restOf(path) {
    const b = path.isIdentifier() && path.scope.getBinding(path.node.name);
    if (!b || !b.path.isVariableDeclarator() || b.path.node.id.type !== 'ObjectPattern') return null;
    const props = b.path.node.id.properties;
    if (!props.some((p) => p.type === 'RestElement' && p.argument === b.identifier)) return null;
    return { names: new Set(props.filter((p) => p.type !== 'RestElement').map(keyName)), source: b.path.get('init') };
  }

  defaultOf(h) {
    const p = this.fnByKey.get(h.fn)?.get('params')[h.idx];
    return p && p.isAssignmentPattern() ? p.get('right') : null;
  }

  // fill the holes of function `fnKey` with what one of its call sites passes
  atCall(methodAV, fnKey, call) {
    const out = new AV();
    const args = call.get('arguments');
    for (const t of methodAV.t) {
      const h = t[0];
      if (t.length !== 1 || h.k !== 'hole' || h.cls !== 'param' || h.fn !== fnKey || !(h.idx >= 0)) { out.addTemplate(t); continue; }
      if (args.slice(0, h.idx + 1).some((a) => a.isSpreadElement())) { out.merge(unknown()); continue; }
      const def = h.def ?? unknown();
      const ctx = this.ev.newCtx();
      const v = h.key ? this.ofOptions(args[h.idx], ctx, def, h.key) : this.ofValue(args[h.idx], ctx, def);
      for (const r of v.t) out.addTemplate(r.length === 1 && r[0].cls === 'param' && r[0].fn === fnKey ? [hole('unknown', 'method')] : r);
    }
    return out;
  }
}
