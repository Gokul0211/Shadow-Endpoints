// Where an object comes from when a function is given it: `init({ http: this.http })`, `load(client)`. The evaluator
// leaves a parameter as a hole, and that is right for text. This walks backwards from one expression through the calls
// that pass it, and returns the functions, class instances and HTTP clients found there.
// A plain search: every place is visited once, so objects that are handed round in circles cost nothing extra.
import { keyOf } from './modules.js';

const MAX_PLACES = 1000; // per question
const MAX_CALLS = 200; // calls by one of a function's names
const MAX_PROPS = 4; // a.b.c.d; stops `node = node.next`
const isLive = (r) => r.kind !== 'obj' && r.kind !== 'arr' && (r.kind !== 'native' || r.lib === 'lib');
const PASS = new Set(['TSNonNullExpression', 'TSAsExpression', 'TSSatisfiesExpression', 'TSInstantiationExpression', 'ParenthesizedExpression', 'AwaitExpression']);

export class Origins {
  constructor(ev, targetsOf) {
    this.ev = ev;
    this.targetsOf = targetsOf;
    this.known = new Map();
    this.cutShort = 0; // questions that ran into MAX_PLACES
  }

  of(path) {
    const known = this.known.get(path.node);
    if (known) return known;
    const spent = this.ev.steps; // a budget of its own: the request that asks keeps the rest of its own
    this.ev.steps = 0;
    const found = new Set();
    this.seen = new Map(); // node -> property chains asked for
    this.queue = [];
    this._add(path, []);
    for (let i = 0; i < this.queue.length && i < MAX_PLACES && !this.ev.exhausted; i++) this._visit(...this.queue[i], found);
    if (this.queue.length > MAX_PLACES || this.ev.exhausted) this.cutShort++;
    this.ev.steps = spent;
    const out = [...found];
    this.known.set(path.node, out);
    return out;
  }

  // ask for `path`.prop.prop...
  _add(path, props) {
    if (!path?.node || props.length > MAX_PROPS) return;
    const chain = props.join('\0');
    if (!this.seen.has(path.node)) this.seen.set(path.node, new Set());
    const chains = this.seen.get(path.node);
    if (chains.has(chain)) return;
    chains.add(chain);
    this.queue.push([path, props]);
  }

  _visit(path, props, found) {
    const n = path.node;
    if (path.listKey === 'params') return this._parameter(path, props);
    if (PASS.has(n.type)) return this._add(path.get(n.type === 'AwaitExpression' ? 'argument' : 'expression'), props);
    if (n.type === 'SequenceExpression') return this._add(path.get('expressions').at(-1), props);
    if (n.type === 'LogicalExpression') { this._add(path.get('left'), props); this._add(path.get('right'), props); return; }
    if (n.type === 'ConditionalExpression') { this._add(path.get('consequent'), props); this._add(path.get('alternate'), props); return; }
    for (const r of this.ev.eval(path, this.ev.newCtx()).refs) this._read(r, props, found);
    if (n.type === 'Identifier') this._variable(path, props);
    else if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
      const name = this.ev._propName(n);
      if (name !== null) this._add(path.get('object'), [name, ...props]);
    }
  }

  // property props[0] of a value the evaluator knows
  _read(ref, props, found) {
    if (!props.length) { if (isLive(ref)) found.add(ref); return; }
    const [name, ...rest] = props;
    for (const p of this._places(ref, name)) this._add(p, rest);
    for (const r of this.ev.getProp(ref, name, this.ev.newCtx()).refs) this._read(r, rest, found);
  }

  // the expressions that give an object literal or a class instance this property
  _places(ref, name) {
    const ev = this.ev;
    if (ref.kind === 'finst') return ev.thisAssign.get(ref.key)?.get(name) ?? [];
    if (ref.kind === 'obj') {
      return [...(ev.objWrites(ref)?.get(name) ?? []), ...ref.path.get('properties')
        .filter((p) => p.isObjectProperty() && !p.node.computed && keyOf(p.node.key) === name).map((p) => p.get('value'))];
    }
    if (ref.kind !== 'inst') return [];
    const out = [];
    let cls = ref.cls;
    for (let depth = 0; cls && !out.length && depth < 6; depth++) {
      out.push(...(ev.thisAssign.get(ev.unitOf(cls.path).key(cls.path.node))?.get(name) ?? []));
      for (const m of cls.path.get('body.body')) {
        if (m.isClassProperty() && !m.node.static && !m.node.computed && m.node.value && keyOf(m.node.key) === name) out.push(m.get('value'));
        if (m.node.kind === 'constructor') for (const p of m.get('params')) if (p.isTSParameterProperty() && this._nameOf(p) === name) out.push(p);
      }
      cls = cls.path.node.superClass ? ev.eval(cls.path.get('superClass'), ev.newCtx()).refs.find((r) => r.kind === 'class' && r !== cls) : null;
    }
    return out;
  }

  _nameOf(param) {
    const n = param.node.type === 'TSParameterProperty' ? param.node.parameter : param.node;
    return (n.type === 'AssignmentPattern' ? n.left : n).name;
  }

  _variable(path, props) {
    const name = path.node.name;
    const b = path.scope.getBinding(name);
    if (!b) { // `constructor(private http: Http)`: Babel binds no variable for it
      const p = path.getFunctionParent()?.get('params').find((x) => x.isTSParameterProperty() && this._nameOf(x) === name);
      if (p) this._parameter(p, props);
      return;
    }
    let p = b.path;
    const pattern = p.isVariableDeclarator() ? p.node.id : p.isAssignmentPattern() ? p.node.left : p.node;
    if (pattern.type === 'ObjectPattern') { // const { http } = args, function f({ http })
      const from = pattern.properties.find((x) => x.type === 'ObjectProperty' && !x.computed && (x.value === b.identifier || x.value.left === b.identifier));
      if (!from) return;
      props = [keyOf(from.key), ...props];
    }
    if (p.isVariableDeclarator()) this._add(p.get('init'), props);
    else if (b.kind === 'param') {
      while (p && p.listKey !== 'params') p = p.parentPath;
      if (p) this._parameter(p, props);
    }
  }

  // what the callers of its function pass for a parameter
  _parameter(param, props) {
    const fn = param.parentPath;
    const idx = param.key;
    const give = (call) => {
      const args = call.get('arguments');
      if (args[idx] && !args.slice(0, idx + 1).some((a) => a.isSpreadElement())) this._add(args[idx], props);
    };
    for (const call of (this.ev.constructions.get(fn.node) ?? []).slice(0, MAX_CALLS)) give(call);
    const p = fn.parentPath;
    if (p?.isCallExpression() && p.node.callee === fn.node) return give(p); // (function ({ http }) {...})(args)
    if (idx === 0 && p?.isCallExpression() && p.node.arguments[0] === fn.node && this.ev._propNameOf(p.node.callee) === 'then') this._add(p.get('callee.object'), props);
    const calls = this.ev.callers.calls(fn);
    if (calls.size <= MAX_CALLS) for (const call of calls) if (this.targetsOf(call).includes(fn.node)) give(call);
  }
}
