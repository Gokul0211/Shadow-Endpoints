// Abstract evaluation of expressions to values (see values.js).
//
// Flow-insensitive: a variable's value is the union of everything assigned to it.
// Context-sensitive for calls: a call evaluates the callee's return expressions
// with the parameters bound to the argument values (depth-limited, memoised,
// cycle-guarded). Properties of config objects, class fields, `this.x` and
// injected services (through TypeScript type annotations) are followed across
// modules (ES imports, CommonJS require, webpack module tables).
import { AV, hole, isDataText, lit, union } from './values.js';
import { Callers } from './callers.js';
import { keyOf } from './modules.js';

const MAX_CALL_DEPTH = 5;
const MAX_DEFS = 24;
const MAX_EXPR_DEPTH = 350;
const MAX_STEPS = 300_000; // evaluations per request call; a count, so that a cut result is the same on every machine

const MAX_SELF_READS = 3;
const WRAPPERS = new Set([
  'ParenthesizedExpression', 'TSAsExpression', 'TSNonNullExpression', 'TSTypeAssertion',
  'TSSatisfiesExpression', 'TypeCastExpression', 'AwaitExpression', 'TSInstantiationExpression',
]);
const innerOf = (n) => (n.type === 'AwaitExpression' ? 'argument' : 'expression');
const IDENTITY_FNS = new Set(['String', 'encodeURIComponent', 'encodeURI', 'decodeURIComponent', 'decodeURI', 'escape', 'unescape', 'structuredClone']);
const IDENTITY_METHODS = new Set(['toString', 'trim', 'trimStart', 'trimEnd', 'valueOf', 'normalize']);

class Memo extends Map {
  partial = new Map(); // key -> { value, at }: incomplete, usable while the value at level `at` is being evaluated
}

export class Evaluator {
  constructor(modules, units) {
    this.modules = modules;
    this.units = units;
    this.memo = new Memo();
    this.exactMemo = new Memo();
    this.exactCallMemo = new Memo();
    this.returnsCache = new Map();
    this.callMemo = new Memo();
    this.refCache = new Map();
    this.classMembersCache = new Map();
    this.stats = { calls: 0, memoHits: 0, depthCut: 0, cycleCut: 0 };
    this.exprDepth = 0;
    this.steps = 0;
    this.deadline = Infinity;
    this.open = 0; // shared values being evaluated, one inside another
    this.openRead = Infinity; // the outermost of them that was read again meanwhile
    this.partials = []; // [memo, key] of the values cut short by that
    this.collecting = new Map(); // constructor parameters whose values are being collected -> level
    this.builtMemo = new Memo();
    this.exactBuiltMemo = new Memo();
    this.active = new Map(); // stored values being evaluated -> level
    this.reading = new Map(); // a property's assignments -> levels of the open evaluations of it
    this.callers = new Callers(units, modules);
    this._index();
    this._indexConstructions();
  }

  unitOf(path) {
    return this.modules.unitOf(path);
  }

  // ---- prepass indexes ------------------------------------------------------
  _index() {
    this.thisAssign = new Map(); // owner key -> Map(prop -> [right paths])
    this.protoAssign = new Map(); // ctor fn key -> Map(prop -> [right paths])
    this.propAssign = new Map(); // binding uid + '.' + prop -> [right paths]
    this.facs = new Map(); // class binding uid -> factory function path (Angular compiled constructors)
    this.facArgsCache = new Map();
    for (const u of this.units) {
      for (const a of u.assigns) {
        const l = a.node.left;
        if (l.type !== 'MemberExpression' || a.node.operator !== '=') continue;
        const prop = this._propName(l);
        if (prop === null) continue;
        const right = a.get('right');
        if (l.object.type === 'ThisExpression') {
          const owner = this.thisOwner(a);
          if (owner) this._push(this.thisAssign, owner.key, prop, right);
        } else if (l.object.type === 'Identifier') {
          const b = a.scope.getBinding(l.object.name);
          if (b) this._push(this.propAssign, this.bindingUid(u, b), prop, right, true);
          if (b && prop === '\u0275fac') this.facs.set(this.bindingUid(u, b), right);
        } else if (
          l.object.type === 'MemberExpression' && !l.object.computed &&
          l.object.property.type === 'Identifier' && l.object.property.name === 'prototype' &&
          l.object.object.type === 'Identifier'
        ) {
          // F.prototype.m = ...
          const b = a.scope.getBinding(l.object.object.name);
          if (b) this._push(this.protoAssign, this.bindingUid(u, b), prop, right);
        }
      }
    }
  }

  // constructor function -> the `new C(...)` and `super(...)` calls that run it
  _indexConstructions() {
    this.constructions = new Map();
    const found = new Map();
    const forwards = new Map();
    for (const u of this.units) {
      for (const call of u.calls) {
        if (!call.node.arguments.length) continue;
        const isSuper = call.node.callee.type === 'Super';
        if (!isSuper && call.node.type !== 'NewExpression') continue;
        this.steps = 0;
        const target = isSuper ? call.findParent((p) => p.isClass()).get('superClass') : call.get('callee');
        for (const r of this.eval(target, this.newCtx()).refs) {
          const ctor = r.kind === 'fn' ? r.path : r.kind === 'class' ? this.constructorOf(r) : null;
          if (!ctor) continue;
          if (!found.has(ctor.node)) found.set(ctor.node, []);
          found.get(ctor.node).push(call);
          const only = call.node.arguments.length === 1 ? call.node.arguments[0] : null;
          const rest = call.getFunctionParent()?.node;
          if (isSuper && only?.type === 'SpreadElement' && rest?.params[0]?.type === 'RestElement' &&
              rest.params[0].argument.name === only.argument.name) forwards.set(rest, ctor.node);
        }
      }
      u.trim();
    }
    // constructor(...a) { super(...a) }: whoever runs it runs the parent's with the same arguments
    for (const from of forwards.keys()) {
      const seen = new Set([from]);
      for (let to = forwards.get(from); to && !seen.has(to); to = forwards.get(to)) {
        seen.add(to);
        found.get(to).push(...(found.get(from) ?? []));
      }
    }
    this.steps = 0;
    // what was evaluated so far did not know the constructions
    this.memo.clear();
    this.callMemo.clear();
    this.constructions = found;
  }

  // the constructor `new C()` runs: the class's own, else the nearest inherited one
  constructorOf(cls, depth = 0) {
    const own = cls.path.get('body.body').find((m) => m.isClassMethod() && m.node.kind === 'constructor' && m.node.body);
    if (own || !cls.path.node.superClass || depth > 6) return own ?? null;
    const parent = this.eval(cls.path.get('superClass'), this.newCtx()).refs.find((r) => r.kind === 'class' && r !== cls);
    return parent ? this.constructorOf(parent, depth + 1) : null;
  }

  // What the program passes for a constructor's parameter: the union over all constructions, as for a variable.
  // Null when none passes it. As at a wrapper's call site, a value that is only data stays a {hole}.
  constructedWith(ctor, idx, name, ctx) {
    const key = `${this.unitOf(ctor).key(ctor.node)}:${idx}:${name}`;
    const memo = ctx.exact ? this.exactBuiltMemo : this.builtMemo;
    const known = this.recall(memo, key);
    if (known !== undefined) return known;
    // `new Event(other.content)`: a construction that reads the parameter being collected adds nothing to the union
    if (this.collecting.has(key)) return this.cut(this.collecting.get(key), null);
    return this.settle(memo, key, (level) => {
      this.collecting.set(key, level);
      try {
        return this._constructedWith(ctor, idx, name, ctx);
      } finally {
        this.collecting.delete(key);
      }
    });
  }

  _constructedWith(ctor, idx, name, ctx) {
    const out = new AV();
    for (const call of (this.constructions.get(ctor.node) ?? []).slice(0, MAX_DEFS)) {
      const args = call.get('arguments');
      if (!args[idx] || args.slice(0, idx + 1).some((a) => a.isSpreadElement())) continue;
      const cuts = this.stats.cycleCut;
      const v = this.evalOnce(args[idx], this.freshEnv(ctx));
      const cyclic = this.stats.cycleCut > cuts; // `new C(this.x)` inside C passes on what C already has
      if (v.widened) out.widened = true;
      for (const r of v.refs) out.addRef(r);
      for (const t of v.t) {
        const text = t.filter((p) => p.k === 'lit').map((p) => p.s).join('');
        if (cyclic && !text) continue;
        const passedOn = t.length === 1 && t[0].cls === 'param' && t[0].idx >= 0;
        out.addTemplate(passedOn || (text && !isDataText(text)) ? t : [{ ...hole('unknown', name), wasParam: true }]);
      }
    }
    return out.isEmpty ? null : out;
  }

  _push(map, key, prop, path, flat = false) {
    if (flat) {
      const k = key + '.' + prop;
      if (!map.has(k)) map.set(k, []);
      map.get(k).push(path);
      return;
    }
    if (!map.has(key)) map.set(key, new Map());
    const m = map.get(key);
    if (!m.has(prop)) m.set(prop, []);
    m.get(prop).push(path);
  }

  _propName(member) {
    if (!member.computed) return member.property.type === 'Identifier' ? member.property.name : member.property.type === 'PrivateName' ? '#' + member.property.id.name : null;
    const p = member.property;
    if (p.type === 'StringLiteral') return p.value;
    if (p.type === 'NumericLiteral') return String(p.value);
    return null;
  }

  _propNameOf(n) {
    return n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression' ? this._propName(n) : null;
  }

  bindingUid(unit, binding) {
    return `${unit.id}@${binding.identifier.start}`;
  }

  // ---- owners of `this` -----------------------------------------------------
  // returns {kind:'class', path, key} | {kind:'fclass', path(fn), key} | {kind:'obj', path, key} | null
  thisOwner(path) {
    let fp = path.findParent((p) => p.isFunction() && !p.isArrowFunctionExpression());
    const cls = path.findParent((p) => p.isClass());
    const unit = this.unitOf(path);
    if (fp && fp.isClassMethod?.() || fp?.isClassPrivateMethod?.()) {
      const c = fp.findParent((p) => p.isClass());
      if (c) return { kind: 'class', path: c, key: unit.key(c.node) };
    }
    if (fp && fp.isObjectMethod()) {
      return { kind: 'obj', path: fp.parentPath, key: unit.key(fp.parentPath.node) };
    }
    if (fp) {
      const par = fp.parentPath;
      // F.prototype.m = function () { this... }
      if (par.isAssignmentExpression() && par.node.left.type === 'MemberExpression') {
        const o = par.node.left.object;
        if (o.type === 'MemberExpression' && !o.computed && o.property.name === 'prototype' && o.object.type === 'Identifier') {
          const b = par.scope.getBinding(o.object.name);
          if (b) return { kind: 'fclass', binding: b, key: this.bindingUid(unit, b) };
        }
      }
      // function F() { this.x = ... }  (constructor function)
      if (fp.isFunctionDeclaration() && fp.node.id) {
        const b = fp.scope.parent?.getBinding(fp.node.id.name) ?? fp.scope.getBinding(fp.node.id.name);
        if (b) return { kind: 'fclass', binding: b, key: this.bindingUid(unit, b) };
      }
      if (par.isVariableDeclarator() && par.node.id.type === 'Identifier') {
        const b = par.scope.getBinding(par.node.id.name);
        if (b) return { kind: 'fclass', binding: b, key: this.bindingUid(unit, b) };
      }
      return null;
    }
    if (cls) return { kind: 'class', path: cls, key: unit.key(cls.node) };
    return null;
  }

  // ---- refs -----------------------------------------------------------------
  ref(kind, id, extra) {
    let r = this.refCache.get(id);
    if (!r) {
      r = { kind, id, ...extra };
      this.refCache.set(id, r);
    }
    return r;
  }
  fnRef(path) {
    const u = this.unitOf(path);
    const name = path.node.id?.name || path.node.key?.name || '';
    return this.ref('fn', 'fn:' + u.key(path.node), { path, unit: u, name });
  }
  classRef(path) {
    const u = this.unitOf(path);
    return this.ref('class', 'class:' + u.key(path.node), { path, unit: u, name: path.node.id?.name || '' });
  }
  instRef(owner) {
    if (owner.kind === 'class') {
      const c = this.classRef(owner.path);
      return this.ref('inst', 'inst:' + c.id, { cls: c, name: c.name });
    }
    if (owner.kind === 'fclass') {
      return this.ref('finst', 'finst:' + owner.key, { binding: owner.binding, key: owner.key, name: owner.binding.identifier.name });
    }
    return this.ref('obj', 'obj:' + owner.key, { path: owner.path, unit: this.unitOf(owner.path), name: '' });
  }
  native(lib, name = '', extra = null) {
    return this.ref('native', `native:${lib}:${name}:${extra?.baseKey ?? ''}`, { lib, name, ...(extra || {}) });
  }

  // ---- entry point ----------------------------------------------------------
  // Depth-guarded: minified bundles contain very deep `+` chains; past MAX_EXPR_DEPTH a value is unknown
  // instead of overflowing the JavaScript stack.
  eval(path, ctx) {
    this.steps++;
    if (this.steps > MAX_STEPS || ((this.steps & 4095) === 0 && Date.now() > this.deadline)) {
      if (this.steps <= MAX_STEPS) this.steps = MAX_STEPS; // out of time: unwind at once
      return AV.unknown('');
    }
    if (this.exprDepth >= MAX_EXPR_DEPTH) {
      this.stats.depthCut++;
      return path && path.node ? AV.unknown(this.hint(path)) : new AV();
    }
    this.exprDepth++;
    try {
      return this._eval(path, ctx);
    } finally {
      this.exprDepth--;
    }
  }

  get exhausted() {
    return this.steps > MAX_STEPS;
  }
  // Start on another request call. True when the previous one ran into the work limit.
  nextCall() {
    const cut = this.exhausted;
    this.steps = 0;
    return cut;
  }

  // ---- values that depend on each other ------------------------------------------
  // In `a = b; b = a` the inner read of `a` adds nothing to `a`, but it leaves `b` short of a's other values. Such
  // a value may only be reused while `a` is being evaluated. What is kept for good never depends on who asked first.
  settle(memo, key, compute) {
    const level = this.open++;
    const outer = this.openRead;
    const mark = this.partials.length;
    this.openRead = Infinity;
    let at = Infinity;
    try {
      const value = compute(level);
      at = this.openRead >= level ? Infinity : this.openRead;
      if (at === Infinity) for (const [m, k] of this.partials.splice(mark)) m.partial.delete(k);
      else for (let i = mark; i < this.partials.length; i++) {
        const p = this.partials[i][0].partial.get(this.partials[i][1]);
        if (p.at > at) p.at = at;
      }
      if (memo && this.steps <= MAX_STEPS) {
        if (at === Infinity) memo.set(key, value);
        else {
          memo.partial.set(key, { value, at });
          this.partials.push([memo, key]);
        }
      }
      return value;
    } finally {
      this.open--;
      this.openRead = Math.min(outer, at);
    }
  }

  recall(memo, key) {
    if (memo.has(key)) {
      this.stats.memoHits++;
      return memo.get(key);
    }
    const p = memo.partial.get(key);
    return p && this.cut(p.at, p.value);
  }

  // `value` stands in for one that is being evaluated at `level`
  cut(level, value) {
    this.stats.cycleCut++;
    this.openRead = Math.min(this.openRead, level);
    return value;
  }

  // A stored value (an assignment's right side, a member of a literal) that is reached again while it is being
  // evaluated, as in `a = [a[0]]`, adds nothing.
  evalOnce(path, ctx) {
    return this.once(path.node, () => this.eval(path, ctx)) ?? new AV();
  }

  once(node, compute) {
    if (this.active.has(node)) return this.cut(this.active.get(node), null);
    return this.settle(null, null, (level) => {
      this.active.set(node, level);
      try {
        return compute();
      } finally {
        this.active.delete(node);
      }
    });
  }

  // Everything assigned to one property (`writes`: its assignments, one array per property). `o.x = o.x || y`
  // reads what it writes: that inner read adds nothing. It may read the property's *other* assignments, but only
  // MAX_SELF_READS deep: ten assignments that all read the property would otherwise be tried in every order.
  evalWrites(writes, ctx) {
    const out = new AV();
    if (!this.reading.has(writes)) this.reading.set(writes, []);
    const levels = this.reading.get(writes);
    if (levels.length >= MAX_SELF_READS) return this.cut(levels[0], out);
    return this.settle(null, null, (level) => {
      levels.push(level);
      try {
        for (const path of writes.slice(0, MAX_DEFS)) out.merge(this.evalOnce(path, ctx));
      } finally {
        levels.pop();
      }
      return out;
    });
  }

  _eval(path, ctx) {
    if (!path || !path.node) return new AV();
    const t = path.node.type;
    if (WRAPPERS.has(t)) return this.eval(path.get(innerOf(path.node)), ctx);
    switch (t) {
      case 'StringLiteral': return AV.str(path.node.value);
      case 'NumericLiteral': case 'BigIntLiteral': case 'DecimalLiteral': return AV.str(String(path.node.value));
      case 'BooleanLiteral': return AV.str(String(path.node.value));
      case 'NullLiteral': case 'RegExpLiteral': return AV.unknown('');
      case 'ImportExpression': {
        const spec = path.node.source;
        const target = spec.type === 'StringLiteral' && this.modules.resolve(spec.value, this.unitOf(path));
        return target ? this.requireOf(this.modules.exportsOfUnit(target), ctx) : AV.unknown('');
      }
      case 'TemplateLiteral': return this.evalTemplate(path, ctx);
      case 'BinaryExpression':
        if (path.node.operator === '+') return AV.concat(this.eval(path.get('left'), ctx), this.eval(path.get('right'), ctx));
        return AV.unknown('n');
      case 'LogicalExpression': {
        if (ctx.exact && path.node.operator !== '&&') {
          const left = this.eval(path.get('left'), ctx);
          const keep = !left.passed ? null : path.node.operator === '||' ? left.truth : left.isPresent ? true : left.isAbsent ? false : null;
          return keep ? left : keep === false ? this.eval(path.get('right'), ctx) : union(left, this.eval(path.get('right'), ctx));
        }
        return union(this.eval(path.get('left'), ctx), this.eval(path.get('right'), ctx));
      }
      case 'ConditionalExpression': {
        const holds = ctx.exact ? this.testOf(path.get('test'), ctx) : null;
        if (holds !== null) return this.eval(path.get(holds ? 'consequent' : 'alternate'), ctx);
        return union(this.eval(path.get('consequent'), ctx), this.eval(path.get('alternate'), ctx));
      }
      case 'AssignmentExpression': return this.eval(path.get('right'), ctx);
      case 'SequenceExpression': { const e = path.get('expressions'); return this.eval(e[e.length - 1], ctx); }
      case 'UnaryExpression': return path.node.operator === 'void' ? AV.undefined() : AV.unknown('');
      case 'Identifier': return this.evalIdentifier(path, ctx);
      case 'MemberExpression': case 'OptionalMemberExpression': return this.evalMember(path, ctx);
      case 'CallExpression': case 'OptionalCallExpression': return this.evalCall(path, ctx);
      case 'NewExpression': return this.evalNew(path, ctx);
      case 'ObjectExpression': return AV.ofRef(this.ref('obj', 'obj:' + this.unitOf(path).key(path.node), { path, unit: this.unitOf(path), name: '' }));
      case 'ArrayExpression': return AV.ofRef(this.ref('arr', 'arr:' + this.unitOf(path).key(path.node), { path, unit: this.unitOf(path), name: '' }));
      case 'ArrowFunctionExpression': case 'FunctionExpression': case 'FunctionDeclaration':
      case 'ObjectMethod': case 'ClassMethod': return AV.ofRef(this.fnRef(path));
      case 'ClassExpression': case 'ClassDeclaration': return AV.ofRef(this.classRef(path));
      case 'ThisExpression': {
        const o = this.thisOwner(path);
        return o ? AV.ofRef(this.instRef(o)) : AV.unknown('this');
      }
      case 'MetaProperty': return AV.ofRef(this.native('importmeta'));
      case 'TaggedTemplateExpression': return AV.unknown('');
      default: return AV.unknown(this.hint(path));
    }
  }

  // Is `x`, `x == null`, `x !== void 0`, ... true? Null when the values do not tell.
  testOf(path, ctx) {
    const n = path.node;
    if (WRAPPERS.has(n.type)) return this.testOf(path.get(innerOf(path.node)), ctx);
    if (n.type === 'UnaryExpression' && n.operator === '!') {
      const v = this.testOf(path.get('argument'), ctx);
      return v === null ? null : !v;
    }
    if (n.type === 'LogicalExpression' && n.operator !== '??') {
      const stop = n.operator === '||';
      const sides = [this.testOf(path.get('left'), ctx), this.testOf(path.get('right'), ctx)];
      return sides.includes(stop) ? stop : sides.includes(null) ? null : !stop;
    }
    if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) {
      const isNull = (x) => x.type === 'NullLiteral';
      const isUndef = (x) => (x.type === 'UnaryExpression' && x.operator === 'void') || (x.type === 'Identifier' && x.name === 'undefined');
      const side = isNull(n.left) || isUndef(n.left) ? 'left' : isNull(n.right) || isUndef(n.right) ? 'right' : null;
      if (!side) return null;
      const v = this.eval(path.get(side === 'left' ? 'right' : 'left'), ctx);
      if (!v.passed || (!v.isAbsent && !v.isPresent)) return null;
      const equal = v.isAbsent && (n.operator.length === 2 || isUndef(n[side]));
      return n.operator[0] === '=' ? equal : !equal;
    }
    if (/Literal$/.test(n.type)) return n.type === 'BooleanLiteral' ? n.value : null;
    const v = this.eval(path, ctx);
    return v.passed ? v.truth : null;
  }

  hint(path) {
    const n = path.node;
    if (!n) return '';
    if (n.type === 'Identifier') return n.name;
    if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') return this._propName(n) ?? '';
    if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') return this.hint(path.get('callee'));
    if (WRAPPERS.has(n.type)) return this.hint(path.get(innerOf(path.node)));
    return '';
  }

  evalTemplate(path, ctx) {
    const quasis = path.node.quasis;
    const exprs = path.get('expressions');
    let v = AV.str(quasis[0].value.cooked ?? quasis[0].value.raw);
    for (let i = 0; i < exprs.length; i++) {
      v = AV.concat(v, this.eval(exprs[i], ctx));
      v = AV.concat(v, AV.str(quasis[i + 1].value.cooked ?? quasis[i + 1].value.raw));
    }
    return v;
  }

  // ---- identifiers & bindings ----------------------------------------------
  evalIdentifier(path, ctx) {
    const name = path.node.name;
    if (name === 'undefined') return AV.undefined();
    const b = path.scope.getBinding(name);
    if (!b) return this.evalGlobal(name);
    return this.evalBinding(b, ctx, path);
  }

  evalGlobal(name) {
    switch (name) {
      case 'window': case 'self': case 'globalThis': case 'global': return AV.ofRef(this.native('global', 'window'));
      case 'location': return AV.ofRef(this.native('location'));
      case 'document': return AV.ofRef(this.native('document'));
      case 'process': return AV.ofRef(this.native('process'));
      case 'localStorage': case 'sessionStorage': return AV.ofRef(this.native('storage', name));
      default: return AV.unknown(name);
    }
  }

  evalBinding(binding, ctx, fromPath) {
    const unit = this.unitOf(binding.path);
    const uid = this.bindingUid(unit, binding);
    if (ctx.exact && !this.isBound(binding, ctx)) ctx = this.freshEnv(ctx);
    const useMemo = ctx.env.size === 0;
    const memo = ctx.exact ? this.exactMemo : this.memo;
    const known = useMemo ? this.recall(memo, uid) : undefined;
    if (known) return known;
    if (ctx.stack.has(uid)) return this.cut(ctx.stack.get(uid), new AV());
    return this.settle(useMemo ? memo : null, uid, (level) => {
      ctx.stack.set(uid, level);
      try {
        return this._binding(binding, unit, ctx);
      } finally {
        ctx.stack.delete(uid);
      }
    });
  }

  // Exact evaluation: the parameters of the functions in ctx.exact hold what one chain of calls passes, a missing
  // argument included, so `opts.prefix ?? "/v3"` has one value and not both. Only what lies inside those
  // functions depends on it.
  isBound(binding, ctx) {
    for (let fn = binding.scope.getFunctionParent(); fn; fn = fn.parent?.getFunctionParent()) {
      if (ctx.exact.has(fn.block)) return true;
    }
    return false;
  }
  freshEnv(ctx) {
    return { ...ctx, env: new Map(), exact: ctx.exact && new Set() };
  }

  _binding(binding, unit, ctx) {
    const name = binding.identifier.name;
    // parameters
    let pp = binding.path;
    while (pp && pp.listKey !== 'params' && !pp.isFunction() && !pp.isProgram()) pp = pp.parentPath;
    if (pp && pp.listKey === 'params' && (binding.kind === 'param' || binding.path.listKey === 'params' || this._insideParam(binding.path, pp))) {
      return this.evalParam(binding, pp, unit, ctx);
    }
    if (binding.kind === 'module') return this.evalImport(binding, unit, ctx);
    const out = new AV();
    const bp = binding.path;
    let n = 0;
    if (bp.isFunctionDeclaration()) out.merge(AV.ofRef(this.fnRef(bp)));
    else if (bp.isClassDeclaration()) out.merge(AV.ofRef(this.classRef(bp)));
    else if (bp.isVariableDeclarator()) {
      if (bp.node.init) {
        if (bp.node.id.type === 'Identifier') out.merge(this.eval(bp.get('init'), ctx));
        else out.merge(this.evalPattern(bp.get('id'), binding.identifier, this.eval(bp.get('init'), ctx), ctx));
      } else if (bp.parentPath?.parentPath?.isForXStatement?.() ) out.merge(AV.unknown(name, 'unknown'));
      else out.undef = true;
    } else if (bp.isIdentifier() && bp.parentPath?.isCatchClause()) out.merge(AV.unknown(name));
    // later assignments
    for (const cv of binding.constantViolations) {
      if (++n > MAX_DEFS) break;
      if (cv.isAssignmentExpression()) {
        const l = cv.node.left;
        if (l.type === 'Identifier' && l.name === name) {
          const op = cv.node.operator;
          if (op === '=') out.merge(this.eval(cv.get('right'), ctx));
          else if (op === '+=') out.merge(AV.concat(out.isEmpty ? AV.unknown(name) : out, this.eval(cv.get('right'), ctx)));
          else if (op === '||=' || op === '??=' || op === '&&=') out.merge(this.eval(cv.get('right'), ctx));
        } else out.merge(this.evalPatternAssign(cv, binding.identifier, ctx));
      } else if (cv.isVariableDeclarator() && cv.node.init) {
        out.merge(this.eval(cv.get('init'), ctx));
      } else if (cv.isFunctionDeclaration()) {
        out.merge(AV.ofRef(this.fnRef(cv)));
      }
    }
    if (out.isEmpty && !(ctx.exact && out.undef)) return AV.unknown(name);
    return out;
  }

  _insideParam(path, pp) {
    for (let p = path; p; p = p.parentPath) if (p === pp) return true; return false;
  }

  evalParam(binding, pp, unit, ctx) {
    const fnPath = pp.parentPath;
    const idx = pp.key;
    const fnKey = unit.key(fnPath.node);
    const node = pp.node.type === 'TSParameterProperty' ? pp.node.parameter : pp.node;
    const left = node.type === 'AssignmentPattern' ? node.left : node;
    const simple = left.type === 'Identifier' && left.name === binding.identifier.name;
    const pkey = `${fnKey}:${idx}`;
    if (ctx.env.has(pkey)) {
      const v = ctx.env.get(pkey);
      if (simple && v.isAbsent && node.type === 'AssignmentPattern') return this.eval(pp.get('right'), ctx).asPassed();
      if (simple) return v.isAbsent && !ctx.exact ? AV.unknown(binding.identifier.name) : v;
      if (ctx.exact) return this.evalPattern(pp, binding.identifier, v, ctx);
    }
    const out = new AV();
    const built = this.constructions.has(fnPath.node) ? this.constructedWith(fnPath, idx, binding.identifier.name, ctx) : null;
    if (simple) {
      out.merge(built ?? AV.ofTemplate([hole('param', binding.identifier.name, { fn: fnKey, idx })]));
      // TypeScript annotation names a class: injected service, config object
      const ann = left.typeAnnotation?.typeAnnotation;
      if (ann?.type === 'TSTypeReference' && ann.typeName.type === 'Identifier') {
        const tb = pp.scope.getBinding(ann.typeName.name);
        if (tb) {
          const tv = this.evalBinding(tb, ctx);
          for (const r of tv.refs) {
            if (r.kind === 'class') out.addRef(this.instRef({ kind: 'class', path: r.path }));
            else if (r.kind === 'native') out.addRef(r);
          }
        } else out.addRef(this.native('type', ann.typeName.name));
      }
      if (node.type === 'AssignmentPattern') out.merge(this.eval(pp.get(pp.node.type === 'TSParameterProperty' ? 'parameter.right' : 'right'), ctx));
      const di = this.injectedFor(fnPath, idx, ctx);
      if (di) out.merge(di);
    } else if (built?.refs.length) {
      out.merge(this.evalPattern(pp, binding.identifier, built, ctx));
    } else {
      out.addTemplate([hole('param', binding.identifier.name, { fn: fnKey, idx: -1 })]);
    }
    return out;
  }

  // Angular compiled constructors get their dependencies from the class factory:
  //   Cls.ɵfac = function (t) { return new (t || Cls)(ɵɵinject(Dep0), ɵɵinject(Dep1)); }
  // so constructor parameter i is whatever the i-th inject(...) argument evaluates to.
  injectedFor(fnPath, idx, ctx) {
    let ownerBinding = null;
    const unit = this.unitOf(fnPath);
    if (fnPath.isClassMethod() && fnPath.node.kind === 'constructor') {
      const cls = fnPath.parentPath.parentPath;
      if (cls.node.id) ownerBinding = cls.parentPath.scope.getBinding(cls.node.id.name) ?? cls.scope.getBinding(cls.node.id.name);
      else if (cls.parentPath.isVariableDeclarator()) ownerBinding = cls.parentPath.scope.getBinding(cls.parentPath.node.id.name);
    } else if (fnPath.isFunctionDeclaration() && fnPath.node.id) {
      ownerBinding = fnPath.parentPath.scope.getBinding(fnPath.node.id.name);
    }
    if (!ownerBinding) return null;
    const uid = this.bindingUid(unit, ownerBinding);
    const fac = this.facs.get(uid);
    if (!fac) return null;
    let args = this.facArgsCache.get(uid);
    if (!args) {
      args = [];
      fac.traverse({
        Function(p) { if (p.node !== fac.node) p.skip(); },
        NewExpression(p) { if (!args.length) { args = p.get('arguments'); p.stop(); } },
      });
      this.facArgsCache.set(uid, args);
    }
    const a = args[idx];
    if (!a || !a.node) return null;
    return this.eval(a, this.freshEnv(ctx));
  }

  // ɵɵinject(Dep) / ɵɵdirectiveInject(Dep): an instance of Dep
  injectOf(v) {
    const out = new AV();
    for (const r of v.refs) {
      if (r.kind === 'class') out.addRef(this.instRef({ kind: 'class', path: r.path }));
      else if (r.kind === 'native') out.addRef(r);
    }
    return out;
  }

  // const {a, b: {c}} = init ;  const [x, y] = init
  evalPattern(pattern, identNode, value, ctx) {
    const chain = [];
    const find = (p) => {
      if (p.node === identNode) return true;
      if (p.isObjectPattern()) {
        for (const prop of p.get('properties')) {
          if (prop.isObjectProperty()) {
            const k = prop.node.computed ? null : keyOf(prop.node.key);
            chain.push({ obj: k });
            if (find(prop.get('value'))) return true;
            chain.pop();
          } else if (prop.isRestElement() && find(prop.get('argument'))) { chain.push({ rest: true }); return true; }
        }
      } else if (p.isArrayPattern()) {
        const els = p.get('elements');
        for (let i = 0; i < els.length; i++) {
          if (!els[i].node) continue;
          chain.push({ idx: i });
          if (find(els[i])) return true;
          chain.pop();
        }
      } else if (p.isAssignmentPattern()) {
        chain.push({ dflt: p.get('right') });
        if (find(p.get('left'))) return true;
        chain.pop();
      }
      return false;
    };
    if (!find(pattern)) return AV.unknown(identNode.name);
    let v = value;
    const out = new AV();
    let dflt = null;
    for (const [i, step] of chain.entries()) {
      if (step.rest) return AV.unknown(identNode.name);
      if (step.dflt && ctx.exact) {
        if (!v.passed || !v.isPresent) v = v.passed && v.isAbsent ? this.eval(step.dflt, ctx).asPassed() : union(v, this.eval(step.dflt, ctx));
        continue;
      }
      if (step.dflt) { dflt = step.dflt; continue; }
      const key = step.obj ?? String(step.idx);
      if (key === null) return AV.unknown(identNode.name);
      if (ctx.exact) { v = this.exactProp(v, key, ctx); continue; }
      const next = new AV();
      for (const r of v.refs) next.merge(this.getProp(r, key, ctx));
      // `{x = '/d'}` of an object known to have no x is the default alone
      if (next.isEmpty && !(v.refs.length && !v.t.length && chain[i + 1]?.dflt)) next.merge(AV.unknown(key));
      v = next;
    }
    out.merge(v);
    if (dflt) out.merge(this.eval(dflt, ctx));
    return out;
  }

  evalPatternAssign(cv, identNode, ctx) {
    return AV.unknown(identNode.name);
  }

  // ---- imports / exports ----------------------------------------------------
  evalImport(binding, unit, ctx) {
    const sp = binding.path;
    const decl = sp.parentPath;
    if (!decl?.isImportDeclaration()) return AV.unknown(binding.identifier.name);
    const spec = decl.node.source.value;
    let name = 'default';
    if (sp.isImportSpecifier()) name = keyOf(sp.node.imported) ?? 'default';
    else if (sp.isImportNamespaceSpecifier()) name = '*';
    const target = this.modules.resolve(spec, unit);
    if (!target) return AV.ofRef(this.native('lib', name === '*' ? 'default' : name, { pkg: spec }));
    return this.exportAV(this.modules.exportsOfUnit(target), name, ctx, 0);
  }

  // `star`: asked through an `export *`, where a module without the name adds nothing
  exportAV(ex, name, ctx, depth, star = false) {
    if (depth > 6) return AV.unknown(name);
    if (name === '*') return this.nsOf(ex);
    const entry = ex.named.get(name);
    if (entry) return this.evalEntry(entry, ex, ctx, depth);
    const out = new AV();
    for (const spec of ex.stars) {
      const from = ex.unit;
      const t = from && this.modules.resolve(spec, from);
      if (t) out.merge(this.exportAV(this.modules.exportsOfUnit(t), name, ctx, depth + 1, true));
    }
    if (ex.whole) {
      const w = this.eval(ex.whole, ctx);
      if (name === 'default') out.merge(w);
      for (const r of w.refs) out.merge(this.getProp(r, name, ctx));
    }
    return out.isEmpty && !star ? AV.unknown(name) : out;
  }

  evalEntry(entry, ex, ctx, depth) {
    if (entry.path) return this.eval(entry.path, ctx);
    if (entry.binding) return this.evalBinding(entry.binding, ctx);
    if (entry.getter) return this.evalReturns(entry.getter, ctx);
    if (entry.reexport && ex.unit) {
      const t = this.modules.resolve(entry.reexport, ex.unit);
      if (!t) return AV.ofRef(this.native('lib', entry.name, { pkg: entry.reexport }));
      return this.exportAV(this.modules.exportsOfUnit(t), entry.name, ctx, depth + 1);
    }
    return AV.unknown('');
  }

  // ---- member access --------------------------------------------------------
  evalMember(path, ctx) {
    const n = path.node;
    let name = this._propName(n);
    if (name === null && n.computed) {
      const pv = this.eval(path.get('property'), ctx);
      if (pv.t.length === 1 && pv.t[0].every((p) => p.k === 'lit')) name = pv.t[0].map((p) => p.s).join('');
    }
    const objPath = path.get('object');
    const objV = this.eval(objPath, ctx);
    const out = new AV();
    if (name === null) {
      if (!n.computed) return AV.unknown('');
      // obj[key] with an unknown key: every value the object (or array) can hold
      for (const r of objV.refs) out.merge(this.allValues(r, ctx));
      return out.isEmpty ? AV.unknown('') : out;
    }
    if (ctx.exact && (objV.isAbsent || objV.refs.some((r) => r.kind === 'obj'))) out.merge(this.exactProp(objV, name, ctx));
    else for (const r of objV.refs) out.merge(this.getProp(r, name, ctx));
    if (name === 'href') for (const t of objV.t) if (t.some((p) => p.k === 'lit')) out.addTemplate(t); // of a URL object
    // properties assigned later: cfg.api = "/x"
    if (objPath.isIdentifier()) {
      const b = objPath.scope.getBinding(objPath.node.name);
      if (b) {
        const lst = this.propAssign.get(this.bindingUid(this.unitOf(objPath), b) + '.' + name);
        if (lst) out.merge(this.evalWrites(lst, ctx));
      }
    }
    if (out.isEmpty && !(ctx.exact && out.undef)) return AV.unknown(name);
    return out;
  }

  // the property of a known value, telling "has no such property" from "unknown"
  exactProp(v, name, ctx) {
    const out = new AV();
    if (v.undef) out.undef = true;
    if (v.t.length) out.merge(AV.unknown(name));
    for (const r of v.refs) {
      if (r.kind !== 'obj' || this.objWrites(r)?.has(name)) {
        const p = this.getProp(r, name, ctx);
        out.merge(p.isEmpty ? AV.unknown(name) : p);
      } else out.merge(this.lastProp(r, name, ctx));
    }
    out.passed = v.passed;
    return out;
  }

  // of an object literal: later properties and spreads replace earlier ones
  lastProp(ref, name, ctx) {
    const out = new AV();
    for (const prop of ref.path.get('properties').reverse()) {
      let v = null;
      if (prop.isSpreadElement()) {
        v = this.once(prop.node, () => this.exactProp(this.eval(prop.get('argument'), ctx), name, ctx));
        if (!v) continue; // x = {...x}
      }
      else if (prop.node.computed) v = AV.unknown(name);
      else if (keyOf(prop.node.key) === name) {
        if (prop.isObjectProperty()) return out.merge(this.evalOnce(prop.get('value'), ctx));
        return out.merge(prop.node.kind === 'get' ? this.evalReturns(prop, ctx) : AV.ofRef(this.fnRef(prop)));
      }
      if (!v || v.isAbsent) continue;
      if (v.isPresent) return out.merge(v);
      out.merge(v);
      out.undef = false; // an earlier property may still hold it
    }
    out.undef = true;
    return out;
  }

  getProp(ref, name, ctx, depth = 0) {
    if (depth > 6) return new AV();
    switch (ref.kind) {
      case 'obj': return this.objProp(ref, name, ctx, depth);
      case 'arr': return this.arrProp(ref, name, ctx);
      case 'ns': return this.nsProp(ref, name, ctx);
      case 'inst': return this.classProp(ref.cls, name, ctx, false, depth);
      case 'class': return this.classProp(ref, name, ctx, true, depth);
      case 'finst': return this.fclassProp(ref, name, ctx);
      case 'native': return this.nativeProp(ref, name, ctx);
      default: return new AV();
    }
  }

  // `const o = {}; o.k = v; o['k2'] = w;`: the values assigned to the properties of a local object literal,
  // by property name (flow-insensitive). Obfuscators build their proxy objects this way.
  objWrites(ref) {
    const unit = this.unitOf(ref.path);
    if (!unit._objWrites) {
      const idx = new Map();
      unit._objWrites = idx;
      for (const a of unit.assigns) {
        if (a.node.operator !== '=' || a.node.left.type !== 'MemberExpression' || a.node.left.object.type !== 'Identifier') continue;
        const l = a.get('left');
        const b = a.scope.getBinding(l.node.object.name);
        const literal = b && (b.path.isVariableDeclarator() ? b.path.node.init : this.iifeArgument(b));
        if (literal?.type !== 'ObjectExpression') continue;
        let key = null;
        if (!l.node.computed && l.node.property.type === 'Identifier') key = l.node.property.name;
        else if (l.node.computed) {
          try {
            const kv = this.eval(l.get('property'), this.newCtx());
            if (kv.t.length === 1 && kv.t[0].length === 1 && kv.t[0][0].k === 'lit') key = kv.t[0][0].s;
          } catch (e) { key = null; }
        }
        if (key === null) continue;
        const nk = unit.key(literal);
        if (!idx.has(nk)) idx.set(nk, new Map());
        const m = idx.get(nk);
        if (!m.has(key)) m.set(key, []);
        m.get(key).push(a.get('right'));
      }
    }
    return unit._objWrites.get(unit.key(ref.path.node)) || null;
  }

  // `(function (e) { e.V1 = "/v1" })(E || (E = {}))`: the object e stands for. TypeScript compiles enums and
  // namespaces to this; the esbuild and minified forms return e, and pass `E || {}` or `{}`.
  iifeArgument(binding) {
    const fn = binding.path.listKey === 'params' ? binding.path.parentPath : null;
    let callee = fn;
    while (callee?.parentPath?.isParenthesizedExpression()) callee = callee.parentPath;
    const call = callee?.key === 'callee' && callee.parentPath.node.type === 'CallExpression' ? callee.parentPath.node : null;
    let arg = call?.arguments[binding.path.key];
    while (arg) {
      if (arg.type === 'LogicalExpression' || arg.type === 'AssignmentExpression') arg = arg.right;
      else if (arg.type === 'ParenthesizedExpression') arg = arg.expression;
      else break;
    }
    return arg;
  }

  objProp(ref, name, ctx, depth) {
    const out = new AV();
    const writes = this.objWrites(ref);
    if (writes && writes.has(name)) out.merge(this.evalWrites(writes.get(name), ctx));
    for (const prop of ref.path.get('properties')) {
      if (prop.isObjectProperty()) {
        const k = prop.node.computed ? null : keyOf(prop.node.key);
        if (k === name) out.merge(this.evalOnce(prop.get('value'), ctx));
      } else if (prop.isObjectMethod()) {
        const k = prop.node.computed ? null : keyOf(prop.node.key);
        if (k === name) {
          if (prop.node.kind === 'get') out.merge(this.evalReturns(prop, ctx));
          else out.merge(AV.ofRef(this.fnRef(prop)));
        }
      } else if (prop.isSpreadElement()) {
        const sv = this.eval(prop.get('argument'), ctx);
        for (const r of sv.refs) out.merge(this.getProp(r, name, ctx, depth + 1));
      }
    }
    return out;
  }

  // every value an object literal or array literal holds (used for obj[unknownKey])
  allValues(ref, ctx) {
    const out = new AV();
    if (ref.kind === 'obj') {
      for (const prop of ref.path.get('properties')) {
        if (prop.isObjectProperty()) out.merge(this.evalOnce(prop.get('value'), ctx));
      }
      const writes = this.objWrites(ref);
      if (writes) for (const rps of writes.values()) out.merge(this.evalWrites(rps, ctx));
    } else if (ref.kind === 'arr') {
      for (const el of ref.path.get('elements')) if (el.node) out.merge(this.evalOnce(el, ctx));
    }
    return out;
  }

  arrProp(ref, name, ctx) {
    const out = new AV();
    if (/^\d+$/.test(name)) {
      const el = ref.path.get('elements')[Number(name)];
      if (el && el.node) out.merge(this.evalOnce(el, ctx));
    }
    return out;
  }

  nsProp(ref, name, ctx) {
    return this.exportAV(ref.ex, name, ctx, 0);
  }

  // members of a class (instance or static), including superclasses
  classProp(clsRef, name, ctx, isStatic, depth) {
    const out = new AV();
    const cpath = clsRef.path;
    const unit = this.unitOf(cpath);
    for (const m of cpath.get('body.body')) {
      const staticMember = !!m.node.static;
      if (m.isClassMethod() || m.isClassPrivateMethod?.()) {
        const k = m.node.computed ? null : m.node.key.type === 'PrivateName' ? '#' + m.node.key.id.name : keyOf(m.node.key);
        if (m.node.kind === 'constructor') {
          if (!isStatic) {
            // constructor parameter properties: constructor(private http: HttpClient)
            for (const p of m.get('params')) {
              if (p.node.type === 'TSParameterProperty') {
                const inner = p.node.parameter.type === 'AssignmentPattern' ? p.node.parameter.left : p.node.parameter;
                if (inner.name === name) {
                  const b = m.scope.getBinding(name);
                  if (b) out.merge(this.evalBinding(b, ctx));
                  else out.merge(this.paramPropertyAV(m, p, inner, ctx)); // Babel registers no binding for these
                }
              }
            }
          }
          continue;
        }
        if (k !== name || staticMember !== isStatic) continue;
        if (m.node.kind === 'get') out.merge(this.evalReturns(m, ctx));
        else if (m.node.kind === 'method') out.merge(AV.ofRef(this.fnRef(m)));
      } else if (m.isClassProperty() || m.isClassPrivateProperty?.() || m.node.type === 'ClassAccessorProperty') {
        const k = m.node.key.type === 'PrivateName' ? '#' + m.node.key.id.name : m.node.computed ? null : keyOf(m.node.key);
        if (k !== name || staticMember !== isStatic) continue;
        if (m.node.value) out.merge(this.eval(m.get('value'), ctx));
        else {
          const ann = m.node.typeAnnotation?.typeAnnotation;
          if (ann?.type === 'TSTypeReference' && ann.typeName.type === 'Identifier') {
            const tb = m.scope.getBinding(ann.typeName.name);
            if (tb) for (const r of this.evalBinding(tb, ctx).refs) if (r.kind === 'class') out.addRef(this.instRef({ kind: 'class', path: r.path }));
          }
        }
      }
    }
    if (!isStatic) {
      // this.name = value, anywhere in the class
      const key = unit.key(cpath.node);
      const lst = this.thisAssign.get(key)?.get(name);
      if (lst) {
        out.merge(this.evalWrites(lst, this.freshEnv(ctx)));
        out.undef = true; // read before it is set
      }
    }
    // superclass
    if (out.isEmpty && cpath.node.superClass) {
      const sv = this.eval(cpath.get('superClass'), ctx);
      for (const r of sv.refs) if (r.kind === 'class' && r !== clsRef) out.merge(this.classProp(r, name, ctx, isStatic, depth + 1));
    }
    return out;
  }

  // `constructor(private api: Api)`: the property is whatever the annotation names (an injected service or a
  // native type), or the compiled factory's i-th dependency.
  paramPropertyAV(ctor, p, inner, ctx) {
    const out = new AV();
    const unit = this.unitOf(ctor);
    out.merge(this.constructedWith(ctor, p.key, inner.name, ctx) ?? AV.ofTemplate([hole('param', inner.name, { fn: unit.key(ctor.node), idx: p.key })]));
    const ann = inner.typeAnnotation?.typeAnnotation;
    if (ann?.type === 'TSTypeReference' && ann.typeName.type === 'Identifier') {
      const tb = ctor.scope.getBinding(ann.typeName.name);
      if (tb) {
        for (const r of this.evalBinding(tb, ctx).refs) {
          if (r.kind === 'class') out.addRef(this.instRef({ kind: 'class', path: r.path }));
          else if (r.kind === 'native') out.addRef(r);
        }
      } else out.addRef(this.native('type', ann.typeName.name));
    }
    const di = this.injectedFor(ctor, p.key, ctx);
    if (di) out.merge(di);
    return out;
  }

  // ES5 constructor functions: this.x = v inside F, F.prototype.m = fn
  fclassProp(ref, name, ctx) {
    const out = new AV();
    const lst = this.thisAssign.get(ref.key)?.get(name);
    if (lst) out.merge(this.evalWrites(lst, this.freshEnv(ctx)));
    const pl = this.protoAssign.get(ref.key)?.get(name);
    if (pl) out.merge(this.evalWrites(pl, ctx));
    return out;
  }

  nativeProp(ref, name, ctx) {
    const lib = ref.lib;
    if (lib === 'location') {
      if (name === 'origin' || name === 'host' || name === 'hostname' || name === 'protocol' || name === 'href') return AV.unknown('origin', 'origin');
      return AV.unknown(name, 'runtime');
    }
    if (lib === 'document') {
      if (name === 'baseURI' || name === 'URL') return AV.unknown('origin', 'origin');
      if (name === 'location') return AV.ofRef(this.native('location'));
      return AV.unknown(name, 'runtime');
    }
    if (lib === 'global') {
      if (name === 'location') return AV.ofRef(this.native('location'));
      if (name === 'document') return AV.ofRef(this.native('document'));
      if (name === 'localStorage' || name === 'sessionStorage') return AV.ofRef(this.native('storage', name));
      return AV.unknown(name);
    }
    if (lib === 'importmeta' || lib === 'process') {
      if (name === 'env') return AV.ofRef(this.native('env'));
      return AV.unknown(name, 'env');
    }
    if (lib === 'type') return new AV(); // an annotation says nothing about the value
    if (lib === 'env') return AV.unknown(name, 'env');
    if (lib === 'lib' && ref.pkg) return AV.ofRef(this.native('lib', name, { pkg: ref.pkg }));
    return AV.unknown(name);
  }

  // ---- calls ----------------------------------------------------------------
  evalCall(path, ctx) {
    const callee = path.get('callee');
    const cn = callee.node;
    const argPaths = path.get('arguments');
    const calleeHint = this.hint(callee);
    if ((calleeHint === '\u0275\u0275inject' || calleeHint === '\u0275\u0275directiveInject') && argPaths[0]) {
      const iv = this.injectOf(this.eval(argPaths[0], ctx));
      return iv.isEmpty ? AV.unknown('') : iv;
    }
    // require("./x") and webpack require(n)
    if (cn.type === 'Identifier') {
      const b = callee.scope.getBinding(cn.name);
      if (!b && cn.name === 'require' && argPaths[0]?.node?.type === 'StringLiteral') {
        const t = this.modules.resolve(argPaths[0].node.value, this.unitOf(path));
        if (!t) return AV.ofRef(this.native('lib', 'default', { pkg: argPaths[0].node.value }));
        return this.requireOf(this.modules.exportsOfUnit(t), ctx);
      }
      if (b) {
        const target = this.modules.webpackTarget(path, b);
        if (target) return this.requireOf(this.modules.exportsOfWebpack(target), ctx);
      }
      if (!b && IDENTITY_FNS.has(cn.name) && argPaths[0]) return this.eval(argPaths[0], ctx);
    }
    // import("./m") as bundlers write it: n.e(1).then(n.bind(n, 7)), and Vite's load(() => import("./m.js"), [...])
    const then = argPaths[0]?.isCallExpression() && this._propNameOf(cn) === 'then' ? argPaths[0] : null;
    if (then && this._propNameOf(then.node.callee) === 'bind' && then.node.callee.object.type === 'Identifier') {
      const b = then.scope.getBinding(then.node.callee.object.name);
      const target = b && this.modules.webpackTarget(then, b, then.node.arguments[1]);
      if (target) return this.requireOf(this.modules.exportsOfWebpack(target), ctx);
    }
    const loads = argPaths[0]?.isArrowFunctionExpression() && !argPaths[0].node.params.length ? argPaths[0].get('body') : null;
    if (loads?.isImportExpression()) return this.eval(loads, ctx);
    // newer webpack: n.e(1).then(() => n(7))
    if (this._propNameOf(cn) === 'then' && loads?.isCallExpression() && loads.node.callee.type === 'Identifier' && loads.node.arguments.length === 1) return this.eval(loads, ctx);
    // JSON.parse(JSON.stringify(x)): a copy of x
    const json = (n, m) => n?.type === 'CallExpression' && n.callee.type === 'MemberExpression' && n.callee.object.name === 'JSON' && n.callee.property.name === m;
    if (json(path.node, 'parse') && json(argPaths[0]?.node, 'stringify')) return this.eval(argPaths[0].get('arguments.0'), ctx);
    if (cn.type === 'MemberExpression' && cn.object.name === 'Object' && cn.property.name === 'assign' && !path.scope.getBinding('Object')) {
      const merged = this.mergedObject(path);
      if (merged) return merged;
    }
    // method calls
    if ((cn.type === 'MemberExpression' || cn.type === 'OptionalMemberExpression')) {
      const mname = this._propName(cn);
      const objV = this.eval(callee.get('object'), ctx);
      const special = this.stringMethod(mname, objV, argPaths, ctx, callee);
      if (special) return special;
      const out = new AV();
      for (const r of objV.refs) {
        if (r.kind === 'native') {
          const nv = this.nativeCall(r, mname, argPaths, ctx);
          if (nv) { out.merge(nv); continue; }
        }
        const fv = mname !== null ? this.getProp(r, mname, ctx) : new AV();
        out.merge(this.applyFns(fv, argPaths, ctx, path));
      }
      if (out.isEmpty) return AV.unknown(mname ?? '');
      return out;
    }
    // plain call: f(...), IIFE, (0, f)(...)
    const fv = this.eval(callee, ctx);
    if (argPaths.length > 1 && fv.refs.length === 1 && fv.refs[0].kind === 'fn' && this.isSpreadHelper(fv.refs[0].path)) {
      const merged = this.mergedObject(path);
      if (merged) return merged;
    }
    const out = this.applyFns(fv, argPaths, ctx, path);
    if (out.isEmpty) return AV.unknown(this.hint(callee));
    return out;
  }

  // `Object.assign(a, b)` and compiled object spreads are the literal {...a, ...b}. The literal is hung on the call's
  // own node, which path.get() reads like any other child.
  mergedObject(path) {
    const n = path.node;
    if (n.arguments.some((a) => a.type === 'SpreadElement')) return null;
    n.merged ??= {
      type: 'ObjectExpression', start: n.start, end: n.end,
      properties: n.arguments.map((argument) => ({ type: 'SpreadElement', argument, start: argument.start, end: argument.end })),
    };
    return this.eval(path.get('merged'), this.newCtx());
  }

  // function f(e) { for (let t = 1; t < arguments.length; t++) { ... } return e }: Babel's and esbuild's object spread
  isSpreadHelper(fn) {
    const { params, body } = fn.node;
    const last = body.type === 'BlockStatement' && body.body.at(-1);
    if (params.length !== 1 || !last || last.type !== 'ReturnStatement' || last.argument?.type !== 'Identifier' || last.argument.name !== params[0].name) return false;
    const loop = body.body.find((s) => s.type === 'ForStatement');
    const test = loop?.test;
    return test?.type === 'BinaryExpression' && [test.left, test.right].some((x) => x.type === 'MemberExpression' && x.object.name === 'arguments' && x.property.name === 'length');
  }

  // the module object: file and position, because the first module of every chunk starts at the same position
  nsOf(ex) {
    return AV.ofRef(this.ref('ns', 'ns:' + (ex.unit?.id ?? (ex.fn && this.unitOf(ex.fn).key(ex.fn.node))), { ex, name: '' }));
  }

  requireOf(ex, ctx) {
    if (ex.whole) return this.eval(ex.whole, ctx);
    return this.nsOf(ex);
  }

  stringMethod(name, objV, argPaths, ctx, callee) {
    if (name === null) return null;
    if (IDENTITY_METHODS.has(name) && objV.t.length) return objV;
    // `base.endsWith("/") ? base.slice(0, -1) : base`
    if ((name === 'slice' || name === 'substring') && objV.t.length && argPaths.length === 2 && callee.parentPath.parentPath.isConditionalExpression()) {
      const [from, to] = argPaths.map((a) => a.node);
      const trims = from.value === 0 && ((to.type === 'UnaryExpression' && to.operator === '-' && to.argument.value === 1) ||
        (to.type === 'BinaryExpression' && to.operator === '-' && to.left.property?.name === 'length' && to.right.value === 1));
      const last = (t) => t[t.length - 1];
      if (trims && objV.t.every((t) => t.length && (last(t).k === 'hole' || last(t).s.endsWith('/')))) {
        const out = new AV();
        for (const t of objV.t) out.addTemplate(last(t).k === 'hole' ? t : [...t.slice(0, -1), lit(last(t).s.slice(0, -1))]);
        return out;
      }
    }
    if (name === 'concat' && objV.t.length) {
      let v = objV;
      for (const a of argPaths) v = AV.concat(v, this.eval(a, ctx));
      return v;
    }
    if (name === 'join') {
      const arrs = objV.refs.filter((r) => r.kind === 'arr');
      if (!arrs.length) return null;
      const sepV = argPaths[0] ? this.eval(argPaths[0], ctx) : AV.str(',');
      const out = new AV();
      for (const r of arrs) {
        let v = null;
        for (const el of r.path.get('elements')) {
          if (!el.node) continue;
          const ev = this.eval(el, ctx);
          v = v === null ? ev : AV.concat(AV.concat(v, sepV), ev);
        }
        out.merge(v ?? AV.str(''));
      }
      return out;
    }
    if ((name === 'replace' || name === 'replaceAll') && objV.t.length && argPaths.length === 2) {
      const a = this.eval(argPaths[0], ctx);
      const b = this.eval(argPaths[1], ctx);
      const pure = (v) => v.t.length === 1 && v.t[0].every((p) => p.k === 'lit');
      if (pure(a) && pure(b)) {
        const find = a.t[0].map((p) => p.s).join('');
        const rep = b.t[0].map((p) => p.s).join('');
        const out = new AV();
        for (const t of objV.t) {
          const parts = t.map((p) => (p.k === 'lit' ? lit(name === 'replace' ? p.s.replace(find, rep) : p.s.split(find).join(rep)) : p));
          out.addTemplate(parts);
        }
        return out;
      }
      return AV.unknown('');
    }
    return null;
  }

  // calls on native objects
  nativeCall(ref, name, argPaths, ctx) {
    if (ref.lib === 'storage' && (name === 'getItem')) {
      const k = argPaths[0] ? this.eval(argPaths[0], ctx) : null;
      const kn = k && k.t.length === 1 && k.t[0].length === 1 && k.t[0][0].k === 'lit' ? k.t[0][0].s : '';
      return AV.unknown(kn, 'runtime');
    }
    if (ref.lib === 'lib' && (name === 'create')) {
      // axios.create({ baseURL }) / ky.create({ prefixUrl }) -> instance with a base
      const cfg = argPaths[0] ? this.eval(argPaths[0], ctx) : new AV();
      let base = cfg.t.length && !cfg.refs.length ? AV.unknown('baseURL') : null; // create(options), options unseen
      for (const r of cfg.refs) {
        for (const k of ['baseURL', 'baseUrl', 'prefixUrl']) {
          const v = this.getProp(r, k, ctx);
          if (!v.isEmpty) { base = v; break; } // an unresolved one stays a hole: {API_URL}/x is not /x
        }
        if (base) break;
      }
      const at = argPaths[0] ?? null;
      const baseKey = (base ? base.t.map((t) => JSON.stringify(t)).join('|') : '') + (at ? `@${this.unitOf(at).key(at.node)}` : '');
      return AV.ofRef(this.native('lib', 'instance', { pkg: ref.pkg, base, baseKey }));
    }
    return null;
  }

  applyFns(fv, argPaths, ctx, callPath) {
    const out = new AV();
    for (const r of fv.refs) {
      if (r.kind === 'fn') out.merge(this.callFn(r, argPaths, ctx, callPath));
    }
    return out;
  }

  callFn(fnRef, argPaths, ctx, callPath) {
    const fnPath = fnRef.path;
    const fnKey = this.unitOf(fnPath).key(fnPath.node);
    if (ctx.depth >= MAX_CALL_DEPTH) { this.stats.depthCut++; return AV.unknown(fnRef.name); }
    if (ctx.callStack.has(fnKey)) return this.cut(ctx.callStack.get(fnKey), AV.unknown(fnRef.name));
    const args = argPaths.map((a) => (a.isSpreadElement() ? null : this.eval(a, ctx)));
    const env = new Map(ctx.env);
    fnPath.node.params.forEach((p, i) => {
      const left = p.type === 'TSParameterProperty' ? p.parameter : p;
      const ident = left.type === 'AssignmentPattern' ? left.left : left;
      if (args[i] && (ctx.exact || ident.type === 'Identifier')) env.set(`${fnKey}:${i}`, ctx.exact ? args[i].asPassed() : args[i]);
      else if (args.every(Boolean)) env.set(`${fnKey}:${i}`, AV.undefined().asPassed());
    });
    const mkey = fnKey + '|' + args.map((a) => (a ? a.t.map((t) => JSON.stringify(t)).join(',') + a.refs.map((r) => r.id).join(',') + (a.undef ? '?' : '') + (a.passed ? '!' : '') : '-')).join(';') + '|' + [...ctx.env.keys()].length;
    const useMemo = ctx.env.size === 0;
    const memo = ctx.exact ? this.exactCallMemo : this.callMemo;
    const known = useMemo ? this.recall(memo, mkey) : undefined;
    if (known) return known;
    this.stats.calls++;
    const exact = ctx.exact && new Set(ctx.exact).add(fnPath.node);
    return this.settle(useMemo ? memo : null, mkey, (level) => {
      const callStack = new Map(ctx.callStack).set(fnKey, level);
      return this.fillNamed(this.evalReturns(fnPath, { env, depth: ctx.depth + 1, stack: new Map(), callStack, exact }), args, ctx);
    });
  }

  // fill("/rooms/$roomId", { $roomId: id }): the function returns its string with the object's keys replaced.
  // Only keys that begin with a punctuation mark, as placeholders do, and that the string contains.
  fillNamed(v, args, ctx) {
    const objects = args.flatMap((a) => a?.refs.filter((r) => r.kind === 'obj') ?? []);
    const named = (r, depth = 0) => r.path.get('properties').flatMap((p) => {
      if (p.isSpreadElement()) return depth > 4 ? [] : this.eval(p.get('argument'), ctx).refs.filter((q) => q.kind === 'obj').flatMap((q) => named(q, depth + 1));
      return p.isObjectProperty() && !p.node.computed && /^[$:{]\w/.test(keyOf(p.node.key) ?? '') ? [p] : [];
    });
    const keys = objects.flatMap((r) => named(r));
    if (!keys.length || !v.t.length) return v;
    keys.sort((a, b) => keyOf(b.node.key).length - keyOf(a.node.key).length);
    const out = new AV();
    for (const r of v.refs) out.addRef(r);
    for (let t of v.t) {
      for (const p of keys) {
        const key = keyOf(p.node.key);
        if (!t.some((q) => q.k === 'lit' && q.s.includes(key))) continue;
        const value = this.eval(p.get('value'), ctx);
        const known = value.t.length === 1 && value.t[0].length === 1 && value.t[0][0].k === 'lit' && !isDataText(value.t[0][0].s);
        const part = known ? value.t[0][0] : { ...hole('unknown', key.replace(/\W|\$/g, '')), wasParam: true };
        t = t.flatMap((q) => (q.k === 'lit' ? q.s.split(key).flatMap((s, i) => (i ? [part, lit(s)] : [lit(s)])) : [q]));
      }
      out.addTemplate(t);
    }
    return out;
  }

  evalReturns(fnPath, ctx) {
    let rets = this.returnsCache.get(fnPath.node);
    if (!rets) {
      rets = [];
      const body = fnPath.get('body');
      if (!body.isBlockStatement()) rets.push(body);
      else for (const p of this.unitOf(fnPath).returns.get(fnPath.node) ?? []) rets.push(p.get('argument'));
      this.returnsCache.set(fnPath.node, rets);
    }
    const out = new AV();
    for (const r of rets.slice(0, MAX_DEFS)) out.merge(this.eval(r, ctx));
    return out;
  }

  // new URL(path, base): the browser's rules, as far as the literal parts allow
  evalURL(path, ctx) {
    const [p, b] = path.get('arguments').map((a) => this.eval(a, ctx));
    if (!b) return p ?? AV.unknown('');
    const out = new AV();
    for (const t of p.t) {
      const first = t[0]?.k === 'lit' ? t[0].s : '';
      if (/^[a-z][a-z0-9+.-]*:/i.test(first)) { out.addTemplate(t); continue; }
      for (const bt of b.t.length ? b.t : [[hole('unknown', 'base')]]) {
        let base = bt;
        const origin = bt[0].k === 'lit' ? bt[0].s.match(/^[a-z][a-z0-9+.-]*:\/\/[^/]+/i) : null;
        const last = bt[bt.length - 1];
        if (first.startsWith('/')) base = origin ? [lit(origin[0])] : [bt[0]]; // an absolute path replaces the base's
        else if (last.k === 'lit' && last.s.length > (bt.length === 1 && origin ? origin[0].length : 0)) {
          base = [...bt.slice(0, -1), lit(last.s.slice(0, last.s.lastIndexOf('/') + 1))]; // and a relative one its last segment
        } else base = [...bt, lit('/')];
        out.addTemplate([...base, ...t]);
      }
    }
    return out.isEmpty ? AV.unknown('') : out;
  }

  evalNew(path, ctx) {
    const callee = path.node.callee;
    if (callee.type === 'Identifier' && callee.name === 'URL' && !path.scope.getBinding('URL')) return this.evalURL(path, ctx);
    const cv = this.eval(path.get('callee'), ctx);
    const out = new AV();
    for (const r of cv.refs) {
      if (r.kind === 'class') out.addRef(this.instRef({ kind: 'class', path: r.path }));
      else if (r.kind === 'fn') {
        const b = r.path.isFunctionDeclaration() && r.path.node.id ? r.path.parentPath.scope.getBinding(r.path.node.id.name) : null;
        const unit = this.unitOf(r.path);
        if (b) out.addRef(this.instRef({ kind: 'fclass', binding: b, key: this.bindingUid(unit, b) }));
      } else if (r.kind === 'native') out.addRef(r);
    }
    if (out.isEmpty) return AV.unknown(this.hint(path.get('callee')));
    return out;
  }

  newCtx() {
    return { env: new Map(), depth: 0, stack: new Map(), callStack: new Map() };
  }
}
