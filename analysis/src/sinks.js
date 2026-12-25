// Sinks: the places where a value becomes an outgoing request.
//
// Fixed, documented list (nothing is recognised by the *name* of a variable):
//
//   fetch(url, {method})            window.fetch, node-fetch style imports
//   new Request(url, {method})
//   x.open(method, url)             XMLHttpRequest  (method must evaluate to an HTTP verb)
//   new WebSocket(url)              method WS
//   new EventSource(url)            method GET
//   navigator.sendBeacon(url)       method POST
//   <lib>(url|config)               axios, ky, got, superagent, ofetch, ... imported from the package
//   <lib>.get|post|put|patch|delete|head|options|request(url|config)
//                                   where the receiver is a known HTTP client:
//                                   an imported library, an axios.create()/ky.create() instance,
//                                   a value typed HttpClient/Http/AxiosInstance, $http, jQuery/$
//   <anything>.get|post|...(url)    receiver of unknown type: accepted only when the first
//                                   argument evaluates to a URL-shaped value ("shape" sinks)
//
// Wrappers are found automatically: when the URL value contains a parameter of
// the enclosing function, that function becomes a derived sink and its call
// sites (in any file) are analysed with the arguments substituted.
import { traverseFast } from '@babel/types';
import { AV, hole, isDataText, lit, renderTemplate, substitute, templateHoles, templateKey } from './values.js';
import { graphqlOperations } from './graphql.js';
import { MethodReader } from './method.js';
import { cleanKeys, configKeys, keysOf, paramFlows, requestInfo } from './request_info.js';
import { rtkEndpoints } from './rtk.js';
import { nextRoutes } from './nextroutes.js';
import { Origins } from './origins.js';

const HTTP_LIBS = new Set([
  'axios', 'ky', 'got', 'superagent', 'ofetch', 'node-fetch', 'cross-fetch', 'isomorphic-fetch', 'wretch',
  'redaxios', 'whatwg-fetch', 'unfetch', 'request', 'needle', 'undici', 'ky-universal', '@angular/common/http',
  '@angular/http', 'vue-resource', 'axios-retry', 'umi-request',
]);
const HTTP_TYPES = new Set(['HttpClient', 'Http', 'AxiosInstance', 'Axios', 'KyInstance', 'Ky', 'SuperAgent', 'HttpService', 'XhrFactory']);
const VERBS = new Map([
  ['get', 'GET'], ['post', 'POST'], ['put', 'PUT'], ['patch', 'PATCH'], ['delete', 'DELETE'], ['del', 'DELETE'],
  ['head', 'HEAD'], ['options', 'OPTIONS'], ['getJSON', 'GET'], ['jsonp', 'GET'],
]);
// the only property names a request is made through
const REQUEST_NAMES = new Set([...VERBS.keys(), 'fetch', 'sendBeacon', 'open', 'ajax', 'request']);
const VERB_SET = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const MAX_CHAIN = 8;
const MAX_SITES = 5000; // call sites followed per wrapper
// data-fetching hooks whose first argument is the URL: package -> exported names
const HOOK_LIBS = { swr: ['default', 'useSWR'], 'swr/immutable': ['default'], '@vueuse/core': ['useFetch'] };

const isAbs = (s) => /^(https?|wss?):\/\//i.test(s);

function firstLit(t) {
  return t.length && t[0].k === 'lit' ? t[0].s : null;
}

export class Sinks {
  constructor(ev, units, opts = {}) {
    this.ev = ev;
    this.units = units;
    this.deadline = opts.deadline ?? Infinity;
    ev.deadline = this.deadline; // a single evaluation must not outlive it either
    this.findings = [];
    this.stats = { sinks: 0, byKind: {}, wrappers: 0, derived: 0, uncalled: 0, shapeRejected: 0 };
    this.seen = new Set();
    this.queued = new Set(); // (origin sink, call site, values) already expanded
    this.fnByKey = ev.callers.byKey;
    this.methods = new MethodReader(ev, this.fnByKey);
    this.targets = new Map(); // call node -> functions it may run
    this.passed = new Map(); // the same, found through objects that functions are given
    this.origins = new Origins(ev, (call) => this.targetsOf(call));
    this.cutSites = new Set(); // wrappers whose call sites were not all evaluated, for a guess
    this.proxySlots = new Set(); // argument positions that some forwarding proxy calls
    for (const u of units) {
      for (const f of u.functions) {
        this.proxySlots.add(this.proxySlot(f.node));
      }
    }
  }

  // ---- classification -----------------------------------------------------
  // A forwarding proxy `function (f, a, b) { return f(a, b); }` (control-flow obfuscators route calls through
  // such helpers): the call is the call of its first argument with the remaining ones.
  proxyCall(call, ctx) {
    if (call.node.type === 'NewExpression') return null;
    if (!call.node.arguments.some((a, i) => this.proxySlots.has(i) && this.mayRequest(a))) return null;
    let v;
    try { v = this.ev.eval(call.get('callee'), ctx); } catch (e) { return null; }
    const fns = v.refs.filter((r) => r.kind === 'fn');
    if (fns.length !== 1) return null;
    const k = this.proxySlot(fns[0].path.node);
    if (k < 0) return null;
    const callArgs = call.get('arguments');
    if (callArgs.length <= k) return null;
    return { callee: callArgs[k], args: callArgs.filter((_, i) => i !== k) };
  }

  // which parameter a forwarding proxy calls; -1 for any other function
  proxySlot(node) {
    if (!node.params.length || node.params.some((p) => p.type !== 'Identifier')) return -1;
    const body = node.body;
    const ret = body.type === 'BlockStatement'
      ? (body.body.length === 1 && body.body[0].type === 'ReturnStatement' ? body.body[0].argument : null)
      : body;
    if (!ret || ret.type !== 'CallExpression' || ret.callee.type !== 'Identifier') return -1;
    const k = node.params.findIndex((p) => p.name === ret.callee.name);
    if (k < 0) return -1;
    const rest = node.params.filter((_, i) => i !== k).map((p) => p.name);
    if (ret.arguments.length !== rest.length || ret.arguments.some((a, i) => a.type !== 'Identifier' || a.name !== rest[i])) return -1;
    return k;
  }

  // Can classify() accept this callee at all? Decided on the node, before anything is evaluated.
  mayRequest(callee) {
    if (callee.type === 'Identifier') return true;
    return (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') && REQUEST_NAMES.has(this.ev._propName(callee));
  }

  mayBeUrl(arg, ctx) {
    return !!arg && !arg.isSpreadElement() && this.ev.eval(arg, ctx).t.some((t) => t[0]?.k !== 'lit' || /^(\/|https?:)/.test(t[0].s));
  }

  classify(call, ctx, override) {
    const n = call.node;
    if (!this.mayRequest(override ? override.callee.node : n.callee)) return null;
    const callee = override ? override.callee : call.get('callee');
    const args = override ? override.args : call.get('arguments');
    const ev = this.ev;
    if (n.type === 'NewExpression') {
      if (callee.isIdentifier() && !callee.scope.getBinding(callee.node.name)) {
        const name = callee.node.name;
        if (name === 'WebSocket') return { kind: 'websocket', method: 'WS', url: args[0], known: true };
        if (name === 'EventSource') return { kind: 'eventsource', method: 'GET', url: args[0], known: true };
        if (name === 'Request') return { kind: 'fetch', url: args[0], opts: args[1], known: true };
      }
      return null;
    }
    // plain call: fetch(...), axios(...), $http(...)
    if (callee.isIdentifier()) {
      const name = callee.node.name;
      const b = callee.scope.getBinding(name);
      if (!b && name === 'fetch') return { kind: 'fetch', url: args[0], opts: args[1], known: true };
      if (!b && (name === '$http' || name === 'axios')) return { kind: 'http', configArg: args[0], known: true };
      if (!b && (name === '$fetch' || name === 'useFetch' || name === 'useLazyFetch')) {
        return { kind: 'fetch', url: args[0], opts: args[1], known: true, lib: 'nuxt' };
      }
      const v = ev.eval(callee, ctx);
      const lib = v.refs.find((r) => r.kind === 'native' && r.lib === 'lib' && HTTP_LIBS.has(r.pkg));
      if (lib) {
        if (/fetch/.test(lib.pkg)) return { kind: 'fetch', url: args[0], opts: args[1], known: true };
        return { kind: 'http', url: args[0], opts: args[1], configArg: args[0], base: this.defaultBase(lib), known: true, lib: lib.pkg };
      }
      const hook = v.refs.find((r) => r.kind === 'native' && r.lib === 'lib' && (HOOK_LIBS[r.pkg] || []).includes(r.name));
      // SWR's second argument is the fetcher, which decides the verb: unknown here
      if (hook) return { kind: hook.name === 'useFetch' ? 'fetch' : 'hook', url: args[0], opts: args[1], known: true, lib: hook.pkg };
      return null;
    }
    if (callee.node.type !== 'MemberExpression' && callee.node.type !== 'OptionalMemberExpression') return null;
    const m = ev._propName(callee.node);
    if (m === null) return null;
    const objPath = callee.get('object');
    // window.fetch(...)
    if (m === 'fetch' && objPath.isIdentifier() && /^(window|self|globalThis|global)$/.test(objPath.node.name) && !objPath.scope.getBinding(objPath.node.name)) {
      return { kind: 'fetch', url: args[0], opts: args[1], known: true };
    }
    if (m === 'sendBeacon' && objPath.isIdentifier() && objPath.node.name === 'navigator') {
      return { kind: 'beacon', method: 'POST', url: args[0], known: true };
    }
    // XMLHttpRequest.open(method, url)
    if (m === 'open' && args.length >= 2) {
      const mv = ev.eval(args[0], ctx);
      const verbs = mv.t.map((t) => (t.length === 1 && t[0].k === 'lit' ? t[0].s.toUpperCase() : null));
      if (verbs.length && verbs.every((v) => v && VERB_SET.has(v))) return { kind: 'xhr', methodAV: mv, url: args[1], known: true };
      return null;
    }
    const isAjax = m === 'ajax' || m === 'request';
    if (!VERBS.has(m) && !isAjax) return null;
    // receiver
    const recv = ev.eval(objPath, ctx);
    let known = false;
    let base = null;
    let lib = null;
    const given = recv.refs.length || !this.mayBeUrl(args[0], ctx) ? [] : this.origins.of(objPath);
    for (const r of [...recv.refs, ...given]) {
      if (r.kind === 'native' && r.lib === 'lib' && (HTTP_LIBS.has(r.pkg) || r.name === 'instance')) { known = true; base = this.defaultBase(r) ?? base; lib = r.pkg; }
      else if (r.kind === 'native' && r.lib === 'type' && HTTP_TYPES.has(r.name)) { known = true; lib = r.name; }
    }
    if (objPath.isIdentifier() && !objPath.scope.getBinding(objPath.node.name) && /^(\$http|\$|jQuery)$/.test(objPath.node.name)) known = true;
    const sink = { kind: 'http', known, base, lib, recv: objPath };
    if (m === 'ajax' || (m === 'request' && args.length === 1)) {
      return { ...sink, url: args.length > 1 ? args[0] : undefined, opts: args[1], configArg: args[0] };
    }
    if (m === 'request') {
      // http.request("GET", url)
      const mv = ev.eval(args[0], ctx);
      const verbs = mv.t.map((t) => (t.length === 1 && t[0].k === 'lit' ? t[0].s.toUpperCase() : null));
      if (verbs.length && verbs.every((v) => v && VERB_SET.has(v)) && args[1]) return { ...sink, methodAV: mv, url: args[1], opts: args[2] };
      return { ...sink, configArg: args[0] };
    }
    if (!args[0]) return null;
    return { ...sink, method: VERBS.get(m), url: args[0], opts: args[1], configArg: args[0] };
  }

  // `client.defaults.baseURL = X`, for the client made at a given place or for the library itself
  defaultBase(ref) {
    if (!this._defaults) {
      this._defaults = new Map();
      for (const unit of this.units) {
        for (const a of unit.assigns) {
          const l = a.node.left;
          if (l.type !== 'MemberExpression' || l.computed || l.property.name !== 'baseURL') continue;
          if (l.object.type !== 'MemberExpression' || l.object.computed || l.object.property.name !== 'defaults') continue;
          for (const r of this.ev.eval(a.get('left.object.object'), this.ev.newCtx()).refs) {
            if (r.kind !== 'native' || r.lib !== 'lib') continue;
            const v = this._defaults.get(r.id) ?? new AV();
            this._defaults.set(r.id, v.merge(this.ev.eval(a.get('right'), this.ev.newCtx())));
          }
        }
      }
    }
    return this._defaults.get(ref.id) ?? ref.base;
  }

  // ---- URL / method values -------------------------------------------------
  urlOf(sink, ctx) {
    const ev = this.ev;
    let urlAV = null;
    let methodAV = sink.methodAV ?? (sink.method ? AV.str(sink.method) : null);
    const fromConfig = (cfgPath) => {
      const cv = ev.eval(cfgPath, ctx);
      const urls = new AV();
      const methods = new AV();
      const dflt = sink.known ? AV.str('GET') : AV.unknown('method');
      for (const t of cv.t) {
        // function request(config) { return axios(config); }: url and method are read at the call sites
        const h = t[0];
        if (t.length !== 1 || h.k !== 'hole' || h.cls !== 'param' || !(h.idx >= 0) || !sink.known || sink.kind !== 'http') continue;
        urls.addTemplate([{ ...h, key: 'url' }]);
        methods.merge(this.methods.ofOptions(cfgPath, ctx, dflt));
      }
      for (const r of cv.refs) {
        if (r.kind !== 'obj' && r.kind !== 'ns') continue;
        const u = ev.getProp(r, 'url', ctx);
        if (!u.isEmpty && !(u.t.length === 1 && u.t[0].length === 1 && u.t[0][0].k === 'hole' && u.t[0][0].name === 'url' && u.t[0][0].cls === 'unknown')) urls.merge(u);
        // `type` is jQuery's older name for `method`
        methods.merge(this.methods.ofObject(r, ctx, sink.lib ? dflt : this.methods.ofObject(r, ctx, dflt, 'type')));
      }
      return { urls, methods };
    };
    if (sink.url) {
      const first = ev.eval(sink.url, ctx);
      // axios.get(config) / fetch(new Request(...)) style: first arg may itself be a config object
      if (first.refs.some((r) => r.kind === 'obj') && first.t.every((t) => t.every((p) => p.k === 'hole'))) {
        const c = fromConfig(sink.url);
        if (!c.urls.isEmpty) { urlAV = c.urls; if (!methodAV && !c.methods.isEmpty) methodAV = c.methods; }
      }
      if (!urlAV) {
        urlAV = new AV().merge(first);
        // client(x) in a helper: x may be the URL or a config object holding it
        if (sink.configArg && sink.known) for (const t of first.t) if (t.length === 1 && t[0].cls === 'param' && t[0].idx >= 0) urlAV.addTemplate([{ ...t[0], key: 'url' }]);
      }
    } else if (sink.configArg) {
      const c = fromConfig(sink.configArg);
      urlAV = c.urls;
      if (!c.methods.isEmpty) methodAV = c.methods;
      else if (!methodAV) methodAV = null;
    }
    if (!methodAV && sink.kind === 'fetch') methodAV = this.methods.ofOptions(sink.opts, ctx, AV.str('GET'));
    if (!methodAV && sink.kind === 'http' && sink.known) {
      methodAV = this.methods.ofOptions(sink.opts, ctx, this.methods.ofOptions(sink.configArg, ctx, AV.str('GET')));
    }
    if (!urlAV) return null;
    // instance base URL (axios.create({baseURL}))
    if (sink.base && !sink.base.isEmpty) {
      const withBase = new AV();
      for (const t of urlAV.t) {
        const f = firstLit(t);
        if (f !== null && isAbs(f)) withBase.addTemplate(t);
        else for (const bt of sink.base.t) withBase.addTemplate(t.length ? [...bt, lit('/'), ...t] : bt); // `//` is collapsed on output
      }
      if (!withBase.isEmpty) urlAV = withBase;
    }
    return { urlAV, methodAV };
  }

  // String literals that sit in a configuration position: an object property value, a class field or a
  // variable initialiser, and look like a URL base (absolute, or a path). A helper whose URL is exactly
  // such a base followed by a bare parameter is a generic request helper, not an endpoint.
  collectConfigLiterals() {
    const set = new Set();
    for (const unit of this.units) {
      if (!unit.program) continue;
      traverseFast(unit.program.node, (n) => {
        const s = n.type === 'ObjectProperty' || n.type === 'ClassProperty' ? n.value : n.type === 'VariableDeclarator' ? n.init : null;
        if (s?.type === 'StringLiteral' && /^(https?:\/\/|\/)[^\s]*$/.test(s.value)) set.add(s.value);
      });
    }
    return set;
  }

  // template = <literal prefix><bare parameter>, and the prefix is a configured base
  isGenericHelper(template) {
    const last = template[template.length - 1];
    if (!last || last.k !== 'hole' || !(last.cls === 'param' || last.wasParam)) return false;
    let parts = template.slice(0, -1);
    if (parts.length && parts[0].k === 'hole') parts = parts.slice(1);
    if (parts.some((p) => p.k === 'hole')) return false;
    const prefix = parts.map((p) => p.s).join('');
    if (!prefix) return true; // nothing but a parameter
    if (!this._config) this._config = this.collectConfigLiterals();
    return this._config.has(prefix) || this._config.has(prefix.replace(/\/+$/, ''));
  }

  urlShaped(t) {
    const f = firstLit(t);
    if (f !== null) return /^\/[^\s/]/.test(f) || isAbs(f) || /^[a-z]+:\/\//i.test(f);
    // {base}/path
    return t.length >= 2 && t[0].k === 'hole' && t[1].k === 'lit' && /^\/[^\s/]/.test(t[1].s);
  }

  // ---- main loop -------------------------------------------------------------
  run() {
    const queue = [];
    for (const unit of this.units) {
      if (!unit.program) continue;
      for (const call of unit.calls) {
        if (Date.now() > this.deadline) { this.stats.timedOut = true; break; }
        this.nextCall();
        let sink;
        const ctx = this.ev.newCtx();
        try {
          sink = this.classify(call, ctx);
          if (!sink) {
            const px = this.proxyCall(call, ctx);
            if (px) { sink = this.classify(call, ctx, px); if (sink) sink.args = px.args; }
          }
          if (!sink) continue;
          const uv = this.urlOf(sink, ctx);
          if (!uv) continue;
          this.stats.sinks++;
          this.stats.byKind[sink.kind] = (this.stats.byKind[sink.kind] || 0) + 1;
          let info = { params: [], auth: false };
          try { info = requestInfo(this.ev, sink, call, ctx); } catch (e) { this.stats.infoErrors = (this.stats.infoErrors || 0) + 1; }
          queue.push({ unit, call, sink, urlAV: uv.urlAV, methodAV: uv.methodAV, via: [], depth: 0, info });
        } catch (e) {
          this.stats.errors = (this.stats.errors || 0) + 1;
          this.stats.lastError = String(e && e.stack ? e.stack : e).slice(0, 300);
        }
      }
      unit.trim();
    }
    this.nextCall();
    while (queue.length) {
      if (Date.now() > this.deadline) { this.stats.timedOut = true; break; }
      const item = queue.shift();
      try {
        this.process(item, queue);
      } catch (e) {
        this.stats.errors = (this.stats.errors || 0) + 1;
        this.stats.lastError = String(e && e.stack ? e.stack : e).slice(0, 300);
      }
      this.nextCall(item.sink.known);
    }
    for (const pass of [graphqlOperations, rtkEndpoints, nextRoutes]) {
      try {
        if (pass === graphqlOperations || pass === nextRoutes) pass(this.units, this);
        else pass(this.units, this.ev, this);
      } catch (e) {
        this.stats.errors = (this.stats.errors || 0) + 1;
        this.stats.lastError = String(e && e.stack ? e.stack : e).slice(0, 300);
      }
    }
    this.nextCall();
    if (this.origins.cutShort) this.stats.originCutoffs = this.origins.cutShort;
    if (Date.now() > this.deadline) this.stats.timedOut = true;
    // `client.get('/x')` on a helper object is first taken for a request by its shape; when the helper was
    // followed to the real request, that finding (with its base and verb) replaces the guess
    const at = (f) => `${f.file}|${f.line}|${f.col}`;
    const followed = new Set(this.findings.filter((f) => f.via?.length).map(at));
    return this.findings.filter((f) => f.known || f.via?.length || !followed.has(at(f)));
  }

  // As with depth, work cut short on an `x.get(k)` that only looks like a request does not make the run incomplete.
  nextCall(known = true) {
    if (!this.ev.nextCall()) return;
    const k = known ? 'workCutoffs' : 'shapeWorkCutoffs';
    this.stats[k] = (this.stats[k] || 0) + 1;
  }

  process(item, queue) {
    const { sink } = item;
    const direct = [];
    const wrapped = new Map(); // fnKey -> templates
    for (const t of item.urlAV.t) {
      const isParam = (h) => h.cls === 'param' && h.idx >= 0;
      // a wrapper's own parameter first; else a verb that only the callers know
      const ph = templateHoles(t).find(isParam) ?? (item.methodAV?.t ?? []).flat().find(isParam);
      if (ph) {
        if (!wrapped.has(ph.fn)) wrapped.set(ph.fn, []);
        wrapped.get(ph.fn).push(t);
      } else direct.push(t);
    }
    for (const t of (sink.known && direct.length > 1 && this.exactUrls(item, wrapped.size > 0)) || direct) {
      if (item.depth && this.isGenericHelper(t)) { this.stats.genericWrappers = (this.stats.genericWrappers || 0) + 1; continue; }
      this.emit(item, t, item.methodAV, false);
    }
    for (const [fnKey, templates] of wrapped) {
      this.stats.wrappers++;
      const sites = item.depth < MAX_CHAIN ? this.callSites(fnKey, sink.known) : [];
      if (!sink.known && this.ev.exhausted) this.cutSites.add(fnKey);
      if (!sites.length) {
        const cutoff = item.depth >= MAX_CHAIN;
        // only a known client's chain makes the run incomplete: `x.get(k)` on anything is mostly not a request
        if (cutoff && sink.known) this.stats.depthCutoffs = (this.stats.depthCutoffs || 0) + 1;
        else if (cutoff) this.stats.shapeDepthCutoffs = (this.stats.shapeDepthCutoffs || 0) + 1;
        else this.stats.uncalled++;
        const only = sink.known && !cutoff && templates.length > 1 && !direct.length && wrapped.size === 1;
        for (const t of (only && this.exactUrls(item, false)) || templates) {
          if (this.isGenericHelper(t)) { this.stats.genericWrappers = (this.stats.genericWrappers || 0) + 1; continue; }
          this.emit(item, t, item.methodAV, !cutoff, cutoff);
        }
        continue;
      }
      // the list was cut short while following a guess, and now a real request depends on it
      if (sink.known && this.cutSites.delete(fnKey)) this.stats.workCutoffs = (this.stats.workCutoffs || 0) + 1;
      const fnPath = this.fnByKey.get(fnKey);
      for (const site of sites) {
        const urls = new AV();
        if (item.urlAV.widened) urls.widened = true;
        const visited = new Set([...(item.fns || []), fnKey]);
        for (const t of templates) for (const r of substitute(t, fnKey, (h, first) => this.argument(h, site, visited, first))) urls.addTemplate(r);
        const methodAV = item.methodAV && this.methods.atCall(item.methodAV, fnKey, site.call);
        const key = [site.unit.key(site.call.node), item.unit.key(item.origin?.node ?? item.call.node),
          ...[...urls.t, ...(methodAV?.t ?? [])].map(templateKey)].join('\u0002');
        if (this.queued.has(key)) continue;
        this.queued.add(key);
        this.stats.derived++;
        const name = [...this.ev.callers.names(fnPath)][0] || '(anonymous)';
        queue.push({
          unit: site.unit, call: site.call, sink, urlAV: urls, methodAV, info: this.carryInfo(item.info, fnKey, site),
          via: [...item.via, { fn: name, file: site.unit.id, ...site.unit.loc(site.call.node) }],
          depth: item.depth + 1, fns: visited, calls: [...(item.calls ?? []), { fnPath, site }], origin: item.origin ?? item.call,
        });
      }
    }
  }

  // Several URLs for one chain of calls: evaluate the request again with every wrapper's parameters set to what
  // this chain passes, so that an option the caller gives (or leaves out) decides between a value and its
  // default. Nothing else decides: a feature flag that is `false` in the code may not be so when it runs. Null when that does not settle it.
  exactUrls(item, followed) {
    const ctx = { ...this.ev.newCtx(), exact: new Set() };
    for (const { fnPath, site } of (item.calls ?? []).toReversed()) {
      const args = site.call.get('arguments');
      if (args.some((a) => a.isSpreadElement())) return null;
      const fnKey = this.ev.unitOf(fnPath).key(fnPath.node);
      const passed = fnPath.node.params.map((p, i) => {
        if (!args[i]) return AV.undefined().asPassed();
        const v = this.ev.eval(args[i], ctx);
        const id = p.type === 'AssignmentPattern' ? p.left : p;
        const out = this.argument({ idx: 0, name: id.name ?? '' }, { args: [v] }, item.fns);
        const kept = new AV().merge(v.t.some((t) => t.length) ? out : null);
        if (v.t.some((t) => !t.length)) kept.addTemplate([]); // "" is a value, not missing data
        for (const r of v.refs) kept.addRef(r);
        kept.undef = v.undef;
        kept.passed = true;
        return kept;
      });
      passed.forEach((v, i) => ctx.env.set(`${fnKey}:${i}`, v));
      ctx.exact.add(fnPath.node);
    }
    const urls = this.urlOf(item.sink, ctx)?.urlAV;
    if (!urls?.t.length || urls.widened || this.ev.exhausted) return null;
    // the outermost caller's own parameter: a hole in the host is only that, elsewhere its call sites are followed
    const isParam = (p) => p.cls === 'param' && p.idx >= 0;
    if (urls.t.some((t) => !t.some((p) => p.k === 'lit') || (followed && t.slice(1).some(isParam)))) return null;
    return urls.t.map((t) => t.map((p) => (isParam(p) ? { ...hole('unknown', p.name), wasParam: true } : p)));
  }

  // The request info of a wrapper's sink, completed with what this call site passes for the parameters that
  // flow into the body / query / config (the wrapper itself cannot know them).
  carryInfo(info, fnKey, site) {
    const mine = (info.flows || []).filter((f) => f.fn === fnKey);
    if (!mine.length) return info;
    const params = new Set(info.params);
    const flows = (info.flows || []).filter((f) => f.fn !== fnKey);
    const callArgs = site.call.get('arguments');
    for (const f of mine) {
      const argPath = callArgs[f.idx];
      if (!argPath || argPath.isSpreadElement()) continue;
      const ctx = this.ev.newCtx();
      try {
        const keys = f.mode === 'cfg' ? configKeys(this.ev, argPath, ctx) : keysOf(this.ev, argPath, ctx);
        for (const k of keys) params.add(k);
        for (const nf of paramFlows(this.ev, argPath, ctx, f.mode)) {
          if (!flows.some((x) => x.fn === nf.fn && x.idx === nf.idx && x.mode === nf.mode)) flows.push(nf);
        }
      } catch (e) { this.stats.infoErrors = (this.stats.infoErrors || 0) + 1; }
    }
    return { params: cleanKeys(params), auth: info.auth, flows };
  }

  // What a call site puts in place of a wrapper's parameter. Values that only fill a path segment with data (a
  // hole, a number, an id) stay a {param}: /api/users/{id} is the endpoint, not /api/users/5. A parameter of
  // the calling function goes on to that function's own call sites; every other hole ends here, so a call site
  // is expanded once. `first`: at the start of the URL, `{base}{path}` still passes on the caller's path.
  argument(h, site, visited, first = false) {
    const data = (cls = 'unknown') => ({ ...hole(cls, h.key ? '' : h.name), wasParam: true });
    let av = site.args[h.idx];
    if (h.key && av) {
      const prop = new AV();
      for (const t of av.t) if (t.length === 1 && t[0].cls === 'param' && t[0].idx >= 0) prop.addTemplate([{ ...t[0], key: h.key }]);
      for (const r of av.refs) if (r.kind === 'obj') prop.merge(this.ev.getProp(r, h.key, this.ev.newCtx()));
      av = prop;
    }
    const out = new AV();
    for (const t of av?.t ?? []) {
      const text = t.filter((p) => p.k === 'lit').map((p) => p.s).join('');
      const only = t.length === 1 && t[0].k === 'hole' ? t[0] : null;
      if (only && only.cls === 'param' && only.idx >= 0 && !visited.has(only.fn)) out.addTemplate([{ ...only, name: h.key ? only.name : h.name }]);
      else if (first && !text && t.some((p) => p.cls === 'param' && p.idx >= 0 && !visited.has(p.fn))) out.addTemplate(t);
      else if (only || !text) out.addTemplate([data(only && only.cls !== 'param' ? only.cls : 'unknown')]);
      else if (isDataText(text)) out.addTemplate([data('runtime')]);
      else out.addTemplate(t);
    }
    return out.isEmpty ? AV.ofTemplate([data()]) : out;
  }

  // the functions a call may run; minified code has many calls of one name, asked about for each such function
  targetsOf(call) {
    let found = this.targets.get(call.node);
    if (found) return found;
    try {
      found = this.ev.eval(call.get('callee'), this.ev.newCtx()).refs.filter((r) => r.kind === 'fn').map((r) => r.path.node);
    } catch (e) { found = []; }
    if (!this.ev.exhausted) this.targets.set(call.node, found);
    return found;
  }

  // `args.http.request(...)`: which functions that runs, when only the callers of the code around it can tell
  passedTargets(call) {
    let found = this.passed.get(call.node);
    if (!found) {
      found = this.origins.of(call.get('callee')).filter((r) => r.kind === 'fn').map((r) => r.path.node);
      if (!this.ev.exhausted) this.passed.set(call.node, found);
    }
    return found;
  }

  // `follow`: also through objects that functions are given; worth its time only for a real request
  callSites(fnKey, follow) {
    if (!this._sites) this._sites = new Map();
    const key = `${fnKey}|${follow}`;
    if (this._sites.has(key)) return this._sites.get(key);
    const fnPath = this.fnByKey.get(fnKey);
    const out = [];
    this._sites.set(key, out);
    if (!fnPath) return out;
    for (const call of this.ev.callers.calls(fnPath)) {
      const targets = this.targetsOf(call);
      if (!targets.includes(fnPath.node) && (!follow || targets.length || !this.passedTargets(call).includes(fnPath.node))) continue;
      const args = call.get('arguments').map((a) => (a.isSpreadElement() ? null : this.ev.eval(a, this.ev.newCtx())));
      out.push({ unit: this.ev.unitOf(call), call, args });
      if (out.length >= MAX_SITES) {
        this.stats.siteCutoffs = (this.stats.siteCutoffs || 0) + 1;
        break;
      }
    }
    return out;
  }

  // ---- output ----------------------------------------------------------------
  emit(item, template, methodAV, uncalled, depthCutoff = false) {
    const { unit, call, sink } = item;
    const holes = templateHoles(template).map((h) => ({ cls: h.cls, name: h.name }));
    const lit_ = template.filter((p) => p.k === 'lit').map((p) => p.s).join('');
    if (!lit_) { // nothing known about this URL
      if (sink.known) this.stats.unknownUrls = (this.stats.unknownUrls || 0) + 1;
      return;
    }
    if (!sink.known && !this.urlShaped(template)) { this.stats.shapeRejected++; return; }
    // base: leading unresolved piece before a path
    let parts = template;
    let base = null;
    if (parts.length && parts[0].k === 'hole') {
      if (parts[0].cls === 'origin') parts = parts.slice(1);
      else if (parts.length > 1 && parts[1].k === 'lit' && /^\//.test(parts[1].s) && !/^\/+$/.test(lit_)) {
        base = `{${parts[0].name || 'base'}}`;
        parts = parts.slice(1);
      } else {
        // {unresolvedCall}{id}/x: which hole is the base and which is data cannot be told
        this.stats.partial_urls = (this.stats.partial_urls || 0) + 1;
        return;
      }
    }
    const text = renderTemplate(parts).replace(/([^:/])\/{2,}/g, '$1/').replace(/^\/{2,}/, '/');
    if (!text || /^(data|blob):/i.test(text)) return; // embedded in the page, no request to a server
    // One finding per verb the call can use. A verb that is not fully known is null ("unknown"), not a guess.
    const verbs = (methodAV?.t ?? []).map((t) => (t.length === 1 && t[0].k === 'lit' ? t[0].s.toUpperCase() : null));
    const complete = verbs.length && verbs.every((v) => VERB_SET.has(v) || v === 'WS');
    const list = complete ? [...new Set(verbs)].sort() : [null];
    for (const method of list) {
      const key = [unit.id, unit.key(call.node), text, method].join('|');
      if (this.seen.has(key)) continue;
      this.seen.add(key);
      this.findings.push({
        file: unit.id, ...unit.loc(call.node), kind: sink.kind, method, url: text, base,
        holes, known: !!sink.known, lib: sink.lib || null, via: item.via, uncalled,
        depthCutoff, widened: !!item.urlAV.widened, params: item.info?.params ?? [], auth: !!item.info?.auth,
      });
    }
  }
}
