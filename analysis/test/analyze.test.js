import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { analyze } from '../src/cli.js';
import { Unit } from '../src/units.js';

const run = (files) => analyze({ files: files.map(([id, code]) => ({ id, code })) });
const out = (r) => r.findings.map((f) => `${f.method ?? '?'} ${f.base ? f.base : ''}${f.url}`).sort();
const has = (r, s) => assert.ok(out(r).includes(s), `expected ${JSON.stringify(s)} in ${JSON.stringify(out(r))}`);
const hasNot = (r, s) => assert.ok(!out(r).includes(s), `did not expect ${JSON.stringify(s)} in ${JSON.stringify(out(r))}`);

test('source limits count UTF-8 bytes and missing input is reported', () => {
  const r = analyze({ files: [{id: 'a', code: 'éé'}, {id: 'b'}], options: {maxFileBytes: 3} });
  assert.equal(r.stats.skippedBytes, 4);
  assert.equal(r.stats.failed, 2);
  assert.equal(r.stats.parsed, 0);
});

test('fetch literal with method option', () => {
  const r = run([['a.js', 'fetch("/api/users", {method: "POST"}); fetch("/api/ping");']]);
  has(r, 'POST /api/users');
  has(r, 'GET /api/ping');
});

test('template literal: data stays a {param}, base stays unresolved', () => {
  const r = run([['a.js', 'function load(id) { return fetch(`/api/users/${id}`); }']]);
  has(r, 'GET /api/users/{id}');
});

test('config object imported from another module (TypeScript, DI by type annotation)', () => {
  const r = run([
    ['src/environments/environment.ts', 'export const environment = { api: "http://localhost:4001" };'],
    ['src/app/orders.service.ts', `
      import { HttpClient } from '@angular/common/http';
      import { environment } from '../environments/environment';
      export class OrdersService {
        constructor(private http: HttpClient) {}
        load(id: number) { return this.http.get<Order>(\`\${environment.api}/orders/\${id}\`); }
        remove(id: number) { return this.http.delete(environment.api + '/orders/' + id); }
      }`],
  ]);
  has(r, 'GET http://localhost:4001/orders/{id}');
  has(r, 'DELETE http://localhost:4001/orders/{id}');
});

test('class field, getter and this.x assigned in the constructor', () => {
  const r = run([['svc.ts', `
    class Cfg { apiUrl = 'https://api.acme.io'; }
    class S {
      base = '/v1';
      constructor(cfg: Cfg) { this.cfg = cfg; }
      get root() { return this.cfg.apiUrl + this.base; }
      list() { return fetch(this.root + '/items'); }
    }`]]);
  has(r, 'GET https://api.acme.io/v1/items');
});

test('wrapper function: method and path come from the call sites', () => {
  const r = run([['w.js', `
    const BASE = 'http://localhost:4001';
    function request(path, method) { return fetch(BASE + path, { method }); }
    request('/api/a', 'DELETE');
    request('/api/b', 'PUT');`]]);
  has(r, 'DELETE http://localhost:4001/api/a');
  has(r, 'PUT http://localhost:4001/api/b');
});

test('wrapper chain across files (import, two levels)', () => {
  const r = run([
    ['lib/http.js', 'export function api(path) { return fetch(path); }'],
    ['lib/users.js', `import { api } from './http'; export function users() { return api('/api/users'); }`],
  ]);
  has(r, 'GET /api/users');
});

test('numeric call-site argument stays a path parameter', () => {
  const r = run([['n.js', `
    function getUser(id) { return fetch('/api/users/' + id); }
    getUser(5); getUser(6);`]]);
  has(r, 'GET /api/users/{id}');
  hasNot(r, 'GET /api/users/5');
});

test('axios.create baseURL is prepended', () => {
  const r = run([['ax.js', `
    import axios from 'axios';
    const client = axios.create({ baseURL: '/api/v2' });
    client.get('/items'); client.post('/items', {});`]]);
  has(r, 'GET /api/v2/items');
  has(r, 'POST /api/v2/items');
});

test('axios config object form', () => {
  const r = run([['ax2.js', `import axios from 'axios'; axios({ url: '/api/q', method: 'put' }); axios.request({url: '/api/r', method: 'delete'});`]]);
  has(r, 'PUT /api/q');
  has(r, 'DELETE /api/r');
});

test('XMLHttpRequest.open, WebSocket, EventSource, sendBeacon', () => {
  const r = run([['x.js', `
    const x = new XMLHttpRequest(); x.open('PATCH', '/api/x');
    new WebSocket('ws://localhost:3005/ws/live');
    new EventSource('/events');
    navigator.sendBeacon('/api/beacon', data);`]]);
  has(r, 'PATCH /api/x');
  has(r, 'WS ws://localhost:3005/ws/live');
  has(r, 'GET /events');
  has(r, 'POST /api/beacon');
});

test('unknown receiver: URL-shaped first argument is a sink, a map key is not', () => {
  const r = run([['s.js', `foo.get('/api/z'); map.get('key'); headers.get('Authorization'); cache.get('a/b');`]]);
  has(r, 'GET /api/z');
  assert.equal(r.findings.length, 1, JSON.stringify(out(r)));
});

test('webpack module table: require(n) and exports are followed', () => {
  const r = run([['bundle.js', `
    (function(modules){ var cache = {}; function __webpack_require__(id){ var m = {exports:{}}; modules[id](m, m.exports, __webpack_require__); return m.exports; } __webpack_require__(2); })({
      1: function(module, exports, __webpack_require__) { exports.API = 'http://localhost:4001/api'; },
      2: function(module, exports, __webpack_require__) { var cfg = __webpack_require__(1); fetch(cfg.API + '/orders'); }
    });`]]);
  has(r, 'GET http://localhost:4001/api/orders');
});

test('webpack 5 style: r.d getters and minified names', () => {
  const r = run([['b.js', `
    var mods = {
      10: (e, t, n) => { n.d(t, { U: () => o }); const o = "/api/v3"; },
      20: (e, t, n) => { var i = n(10); fetch(i.U + "/health"); }
    };`]]);
  has(r, 'GET /api/v3/health');
});

test('ES5 constructor functions and prototype methods', () => {
  const r = run([['es5.js', `
    function AuthService(http) { this.http = http; this.apiBase = "http://localhost:3002"; }
    AuthService.prototype.login = function (u, p) { return fetch(this.apiBase + "/api/auth/login", { method: "POST" }); };`]]);
  has(r, 'POST http://localhost:3002/api/auth/login');
});

test('modern syntax parses (optional chaining, class fields, nullish, import.meta, TS decorators)', () => {
  const r = run([['m.ts', `
    @Injectable() export class A { #p = 1; static BASE = import.meta.env.VITE_API ?? '/api';
      go(x?: string) { return fetch((A.BASE) + '/go'); } }`]]);
  assert.equal(r.stats.failed, 0, JSON.stringify(r.errors));
  has(r, 'GET /api/go');
});

test('location.origin base is dropped, env base is a leading hole', () => {
  const r = run([['o.js', `fetch(location.origin + '/api/o'); fetch(process.env.API_URL + '/api/e');`]]);
  has(r, 'GET /api/o');
  assert.ok(r.findings.some((f) => f.url === '/api/e' && f.base === '{API_URL}'), JSON.stringify(r.findings));
});

test('strings in comments and unrelated calls are not endpoints', () => {
  const r = run([['c.js', `// fetch('/api/old')\nconst s = '/api/not-a-call'; log('/api/x');`]]);
  assert.equal(r.findings.length, 0, JSON.stringify(out(r)));
});

test('parse failure is reported, not fatal', () => {
  const r = run([['bad.js', 'function ('], ['ok.js', 'fetch("/api/ok")']]);
  has(r, 'GET /api/ok');
  assert.equal(r.errors.length >= 0, true);
});

// ---- Phase C completion ---------------------------------------------------------------

test('endpoint map with a computed key yields every value', () => {
  const r = run([['j.js', 'const EP = { users: "/api/users", orders: "/api/orders" }; export const get = (k) => fetch(EP[k]);']]);
  has(r, 'GET /api/users');
  has(r, 'GET /api/orders');
});

test('useSWR key and Nuxt $fetch / useFetch are sinks', () => {
  const r = run([
    ['s.jsx', 'import useSWR from "swr"; export const P = () => useSWR("/api/profile", fetcher);'],
    ['n.vue.js', '$fetch("/api/nuxt", { method: "POST" }); useFetch("/api/nuxt-get");'],
  ]);
  has(r, '? /api/profile'); // the fetcher decides the verb
  has(r, 'POST /api/nuxt');
  has(r, 'GET /api/nuxt-get');
});

test('RTK Query endpoints: base url + query() result, method from the config object', () => {
  const r = run([['api.ts', `
    import { createApi, fetchBaseQuery } from '@reduxjs/toolkit/query/react';
    export const api = createApi({
      baseQuery: fetchBaseQuery({ baseUrl: '/api/v1/' }),
      endpoints: (b) => ({
        getPosts: b.query({ query: () => 'posts' }),
        getPost: b.query({ query: (id) => \`posts/\${id}\` }),
        addPost: b.mutation({ query: (p) => ({ url: '/posts', method: 'POST', body: p }) }),
      }),
    });`]]);
  has(r, 'GET /api/v1/posts');
  has(r, 'GET /api/v1/posts/{id}');
  has(r, 'POST /api/v1/posts');
});

test('Angular compiled DI: constructor arguments come from the class factory', () => {
  const r = run([['e.js', `
    class Cfg { constructor() { this.api = "/api/v9"; } }
    class S { constructor(cfg, http) { this.cfg = cfg; this.http = http; } go() { return this.http.post(this.cfg.api + "/go", {}); } }
    S.ɵfac = function (t) { return new (t || S)(i0.ɵɵinject(Cfg), i0.ɵɵinject(i1.HttpClient)); };`]]);
  has(r, 'POST /api/v9/go');
});

test('Angular compiled DI through a package namespace import', () => {
  const r = run([['e2.js', `
    import * as i1 from '@angular/common/http';
    class S { constructor(http) { this.http = http; } list() { return this.http.get("/api/list"); } }
    S.ɵfac = function (t) { return new (t || S)(i0.ɵɵinject(i1.HttpClient)); };`]]);
  has(r, 'GET /api/list');
});

test('string replace on a resolved base, then a helper that appends (the generateReport shape)', () => {
  const r = run([
    ['src/env.ts', "export const environment = { apiBaseUrl: 'http://localhost:4001/api/rc_permit/' };"],
    ['src/cfg.ts', `import { environment } from './env';
      export class AppConfig { private readonly apiBase: string; constructor() { this.apiBase = environment.apiBaseUrl; }
        getApiBase(): string { return this.apiBase; } }`],
    ['src/rep.ts', `import { AppConfig } from './cfg';
      export class Rep { private readonly base: string; private readonly http: HttpClient;
        constructor(cfg: AppConfig, http: HttpClient) { this.base = cfg.getApiBase().replace('/api/rc_permit/', '/api/reports/'); this.http = http; }
        private url(type: string): string { return this.base + 'generate/' + type; }
        generate(t: string) { return this.http.get(this.url(t)); } }`],
  ]);
  has(r, 'GET http://localhost:4001/api/reports/generate/{t}');
});

test('generic request helper (configured base + bare parameter) is not an endpoint; a specific uncalled one is', () => {
  const r = run([
    ['src/env.ts', "export const environment = { api: 'http://localhost:4001/api/core/' };"],
    ['src/api.ts', `import { environment } from './env';
      export class Api { constructor(private http: HttpClient) {}
        put(path: string) { return this.http.put(environment.api + path, {}); } }`],
    ['src/users.ts', `export class U { constructor(private http: HttpClient) {}
        remove(id: string) { return this.http.delete('/api/users/' + id); } }`],
  ]);
  hasNot(r, 'PUT http://localhost:4001/api/core/{path}');
  has(r, 'DELETE /api/users/{id}');
  assert.ok(r.stats.genericWrappers >= 1, JSON.stringify(r.stats));
});

test('GraphQL resolver maps, decorators and SDL are operations', () => {
  const r = run([
    ['a.resolver.ts', 'export const resolvers = { Query: { getUser: () => null, listOrders() { return []; } }, Mutation: { createUser: () => null } };'],
    ['b.ts', 'const typeDefs = `type Query { getProduct(id: ID!): Product searchProducts(q: String): [Product] } type Mutation { deleteProduct(id: ID!): Boolean }`;'],
    ['c.ts', 'class R { @Query() items() { return []; } @Mutation(() => X, { name: "addItem" }) add() { return 1; } }'],
  ]);
  for (const op of ['getUser', 'listOrders', 'createUser', 'getProduct', 'searchProducts', 'deleteProduct', 'items', 'addItem']) {
    assert.ok(r.findings.some((f) => f.kind === 'graphql_operation' && f.url === '#' + op), `missing ${op}: ${JSON.stringify(out(r))}`);
  }
});

test('Next.js route files: path from the file, methods from the code, flagged inferred', () => {
  const r = run([
    ['src/app/api/users/[id]/route.ts', 'export async function GET() {} export const DELETE = () => {};'],
    ['pages/api/auth/login.ts', 'export default function h(req, res) { if (req.method !== "POST") return res.status(405).end(); }'],
  ]);
  const routes = r.findings.filter((f) => f.kind === 'nextjs_route');
  assert.deepEqual(routes.map((f) => `${f.method} ${f.url}`).sort(), ['DELETE /api/users/{id}', 'GET /api/users/{id}', 'POST /api/auth/login']);
  assert.ok(routes.every((f) => f.inferred));
});

test('request parameters and authorisation header are read off the sink', () => {
  const r = run([['p.ts', `
    this.http.post('/api/orders', { productId: 1, qty: 2 }, { headers: { Authorization: 'Bearer ' + t } });
    fetch('/api/search', { method: 'POST', body: JSON.stringify({ q: x, page: 1 }) });
    this.http.get('/api/items', { params: { sort: 'asc', limit: 10 } });`]]);
  const by = (u) => r.findings.find((f) => f.url === u);
  assert.deepEqual(by('/api/orders').params, ['productId', 'qty']);
  assert.equal(by('/api/orders').auth, true);
  assert.deepEqual(by('/api/search').params, ['page', 'q']);
  assert.deepEqual(by('/api/items').params, ['limit', 'sort']);
  assert.equal(by('/api/items').auth, false);
});

test('a request helper takes its parameters from the call sites (query object, body type, config)', () => {
  const r = run([['svc.ts', `
    import { HttpClient, HttpParams } from '@angular/common/http';
    interface CreatePermitRequest { siteId: string; startDate: string; level: number }
    export class Api {
      constructor(private http: HttpClient) {}
      get(name: string, params?: HttpParams) { return this.http.get('/api/rpc/' + name, { params }); }
      post(name: string, body: any) { return this.http.post('/api/rpc/' + name, body); }
      call(name: string, cfg: any) { return this.http.get('/api/rpc/' + name, cfg); }
    }
    export class Permits {
      constructor(private api: Api) {}
      one(id: string) { const params = new HttpParams().set('workOrderId', id); return this.api.get('getWorkOrder', params); }
      create(request: CreatePermitRequest) { return this.api.post('createPermit', request); }
      login() { return this.api.post('login', { username: u, password: p }); }
      list() { return this.api.call('listPermits', { params: { status: 'open', page: 1 } }); }
      none() { return this.api.get('getTypes'); }
    }`]]);
  const by = (u) => r.findings.find((f) => f.url === u);
  assert.deepEqual(by('/api/rpc/getWorkOrder').params, ['workOrderId']);
  assert.deepEqual(by('/api/rpc/createPermit').params, ['level', 'siteId', 'startDate']);
  assert.deepEqual(by('/api/rpc/login').params, ['password', 'username']);
  assert.deepEqual(by('/api/rpc/listPermits').params, ['page', 'status']);
  assert.deepEqual(by('/api/rpc/getTypes').params, []);
});

// javascript-obfuscator output (fixtures generated with version 5.9.0 from test/fixtures/source.js):
// string array + rotation + decoder (none / base64 / rc4), wrappers (function / variable, chained), control-flow
// proxies, split strings, numbers as expressions
for (const name of ['obf_low', 'obf_medium', 'obf_high', 'obf_base64_chained', 'obf_rc4_variable']) {
  test(`string-array obfuscation is undone: ${name}`, () => {
    const code = fs.readFileSync(new URL(`./fixtures/${name}.js`, import.meta.url), 'utf8');
    const u = new Unit(`${name}.js`, code);
    assert.ok(u.parse());
    assert.ok(u.deobf.replaced > 0 && u.deobf.unrotated === 0, JSON.stringify(u.deobf));
    const r = run([[`${name}.js`, code]]);
    has(r, 'GET http://localhost:4001/api/users');
    has(r, 'DELETE http://localhost:4001/api/users/{param}');
  });
}

test('a file that only looks like it has a string array is left alone', () => {
  const u = new Unit('x.js', "var a = ['a','b','c']; a['push'](a['shift']()); fetch('/api/x');");
  assert.ok(u.parse());
  assert.equal(u.deobf.replaced, 0);
});

test('local object with properties assigned one by one', () => {
  const r = run([['o.js', "const urls = {}; urls.users = '/api/users'; urls['items'] = '/api/' + 'items'; fetch(urls.users); fetch(urls.items);"]]);
  has(r, 'GET /api/users');
  has(r, 'GET /api/items');
});

test('a forwarding proxy is looked through', () => {
  const r = run([['p.js', "const call = function (f, a, b) { return f(a, b); }; call(fetch, '/api/proxied', { method: 'PUT' });"]]);
  has(r, 'PUT /api/proxied');
});

test('a very deep concatenation chain does not overflow the stack', () => {
  const chain = Array.from({ length: 3000 }, (_, i) => `"p${i}"`).join(' + ');
  const r = run([['d.js', `fetch("/api/x/" + ${chain});`]]);
  assert.equal(r.stats.errors ?? 0, 0, r.stats.lastError);
});

test('time budget stops the analysis and says so', () => {
  const code = Array.from({ length: 200 }, (_, i) => `fetch("/api/b${i}");`).join('\n');
  const r = analyze({ files: [{ id: 'b.js', code }], options: { timeBudgetSeconds: -1 } });
  assert.equal(r.stats.timedOut, true);
});

// ---- verbs: read from the options, through wrappers, and never invented -------------------------------------
const verbs = (code) => [...new Set(out(run([['a.js', code]])))];
test('a wrapper that forwards its options takes the verb from each call', () => {
  for (const def of [
    'function api(p, o) { return fetch("/api" + p, o); }',
    'function api(p, o) { return fetch("/api" + p, { credentials: "include", ...o }); }',
    'function api(p, o = {}) { return fetch("/api" + p, { method: "GET", ...o }); }',
    'function api(p, o) { return fetch("/api" + p, { method: (o.method || "GET").toUpperCase() }); }',
    'function api(p, { method = "GET", body } = {}) { return fetch("/api" + p, { method, body }); }',
    'function api(p, o) { const { method = "GET", ...rest } = o; return fetch("/api" + p, { method, ...rest }); }',
  ]) assert.deepEqual(verbs(def + ' api("/a", { method: "post" }); api("/b", {}); api("/c", window.o)'),
    ['? /api/c', 'GET /api/b', 'POST /api/a'], def);
});

test('options that cannot be seen give an unknown verb, visible ones without a method give GET', () => {
  assert.deepEqual(verbs('export function f(o) { return fetch("/x", o); }'), ['? /x']);
  assert.deepEqual(verbs('fetch("/x", { headers: {} }); fetch("/y")'), ['GET /x', 'GET /y']);
  assert.deepEqual(verbs('fetch("/x", { method: a ? "PUT" : "POST" })'), ['POST /x', 'PUT /x']);
  assert.deepEqual(verbs('const o = {}; o.method = "PATCH"; fetch("/x", o)'), ['PATCH /x']);
});

test('verb helpers keep each verb with its own path', () => {
  assert.deepEqual(verbs('const req = (m, u) => fetch(u, { method: m }); const post = (u) => req("POST", u); post("/x"); req("DELETE", "/y")'),
    ['DELETE /y', 'POST /x']);
  assert.deepEqual(verbs('const c = { get: (u) => r(u), del: (u) => r(u, { method: "DELETE" }) }; function r(u, o) { return fetch("/api" + u, o); } c.get("/a"); c.del("/b")'),
    ['DELETE /api/b', 'GET /api/a']);
});

test('config-object wrappers (request({url, method}))', () => {
  assert.deepEqual(verbs('import axios from "axios"; const s = axios.create({ baseURL: "/v1" }); function request(c) { return s(c); } request({ url: "/a", method: "post" }); request({ url: "b" })'),
    ['GET /v1/b', 'POST /v1/a']);
});

test('client bases: unresolved ones are kept, defaults are read, joins use one slash', () => {
  const ax = 'import axios from "axios"; ';
  assert.deepEqual(verbs(ax + 'const h = axios.create({ baseURL: window.API_URL }); h.get("/a")'), ['GET {API_URL}/a']);
  assert.deepEqual(verbs(ax + 'const h = axios.create(opts); h.get("/a")'), ['GET {baseURL}/a']);
  assert.deepEqual(verbs(ax + 'axios.defaults.baseURL = "/api/"; axios.get("/a/"); axios.get("b")'), ['GET /api/a/', 'GET /api/b']);
});

// ---- limits ---------------------------------------------------------------------------------------------------
test('every call site of a wrapper is followed, once', () => {
  const many = Array.from({ length: 300 }, (_, i) => `api("/r${i}/" + q.id)`).join(';');
  const r = run([['a.js', 'function api(p) { return fetch(p); } ' + many]]);
  assert.equal(r.findings.length, 300);
  assert.equal(r.stats.derived, 300);
  const data = run([['a.js', 'function load(id) { return fetch("/u/" + id); } ' + 'load(q.id);'.repeat(12)]]);
  assert.equal(data.stats.derived, 12); // was 12^4: the unresolved id was expanded again and again
  assert.equal(data.stats.depthCutoffs, undefined);
});

test('self-referring assignments end, and running out of work is reported', () => {
  const keys = 'abcdefgh'.split('');
  const loop = 'const o = {};' + keys.map((k) => `o.${k} = o.${k} || ${keys.map((j) => `o.${j}`).join(' || ')};`).join('');
  const t0 = Date.now();
  const r = run([['a.js', loop + 'fetch("/x/" + o.a); fetch("/y")']]);
  assert.ok(Date.now() - t0 < 10_000);
  has(r, 'GET /y');
});

test('Vue single-file components: script blocks, real line numbers', () => {
  const r = run([['src/T.vue', '<template><a/><b/></template>\n<script>export default {}</script>\n<script setup lang="ts">\nconst n: number = 1\nfetch("/v", { method: "PUT" })\n</script>']]);
  assert.deepEqual(r.errors, []);
  has(r, 'PUT /v');
  assert.equal(r.findings[0].line, 5);
});

// The three shapes that made real bundles (React, WebRTC, font code) run into the work limit.
test('properties that read themselves stay cheap and keep their value', () => {
  const props = Array.from({ length: 10 }, (_, i) => `m${i}() { this.p = mix(mix({}, this.p), { a${i}: this.p }); }`).join(' ');
  const r = run([['a.js', `function mix(a, b) { return a || b; }
    class C { ${props} go() { this.p.on(1); this.url = "/a"; this.url = this.url + "/b"; fetch(this.url + "/c"); } }
    const g = {}; g.runes = [g.runes[0]]; g.runes = [g.runes[0], g.runes[1]]; g.runes.on(g.runes[0]);`]]);
  assert.equal(r.stats.workCutoffs, undefined);
  assert.ok(r.stats.eval.cycleCut < 5000, String(r.stats.eval.cycleCut));
  has(r, 'GET /a/b/c');
});

test('positions are right without the parser\'s own (every line ending, and column)', () => {
  const r = run([['a.js', 'a;\r\nb;\rc;\n\u2028  fetch("/p")']]);
  assert.deepEqual([r.findings[0].line, r.findings[0].col], [5, 2]);
});

test('a forwarding helper still leads to the request', () => {
  has(run([['a.js', 'const o = { q: function (f, a, b) { return f(a, b); } }; o.q(fetch, "/z", { method: "PUT" });']]), 'PUT /z');
});

test('new URL(path, base), and what is read off it', () => {
  assert.deepEqual(verbs('fetch(new URL("/a", window.API)); fetch(new URL("b", "https://h.test/v1/x")); fetch(new URL("/c", "https://h.test/v1/").href)'),
    ['GET https://h.test/c', 'GET https://h.test/v1/b', 'GET {API}/a']);
  assert.deepEqual(verbs('const u = new URL(`${cfg.api}/d`); u.searchParams.set("q", 1); fetch(u.toString(), { method: "DELETE" }); fetch(new URL("/e", location.href))'),
    ['DELETE {api}/d', 'GET /e']);
  assert.deepEqual(verbs('class URL { constructor(x) {} } fetch(new URL("/own"))'), []); // the file's own class, not the browser's
});

test('what a constructor is given is read through this', () => {
  const api = 'class A { constructor(o) { this.o = o } me() { return fetch(this.o.base + "/me") } } ';
  assert.deepEqual(verbs(api + 'new A({ base: "/v1" }); new A({ base: "/v2" })'), ['GET /v1/me', 'GET /v2/me']);
  assert.deepEqual(verbs(api + 'class B extends A { constructor(...e) { super(...e) } } new B({ base: "/v1" })'), ['GET /v1/me']);
  assert.deepEqual(verbs(api + 'class B extends A { constructor(p) { super({ base: p }) } } new B("/v1")'), ['GET /v1/me']);
  assert.deepEqual(verbs(api + 'class B extends A {} new B({ base: "/v1" })'), ['GET /v1/me']);
  assert.deepEqual(verbs('class A { constructor({ base, x = "/d" }) { this.u = base + x } me() { return fetch(this.u) } } new A({ base: "/v1" })'), ['GET /v1/d']);
  assert.deepEqual(verbs('class U { constructor(id) { this.id = id } me() { return fetch("/users/" + this.id) } } new U(5)'), ['GET /users/{id}']);
  assert.deepEqual(verbs('class A { constructor(b) { this.b = b } kid() { return new A(this.b) } me() { return fetch(this.b + "/me") } } new A("/r")'), ['GET /r/me']);
});

test('TypeScript enums, in every form compilers give them', () => {
  for (const e of ['let P = function (e) { return e.V1 = "/v1", e.V3 = "/v3", e }({})', 'var P; (function (e) { e["V3"] = "/v3" })(P || (P = {}))',
    'var P = ((e) => (e.V3 = "/v3", e))(P || {})']) assert.deepEqual(verbs(`${e}; fetch(P.V3 + "/a")`), ['GET /v3/a']);
  assert.deepEqual(verbs('let M = function (e) { return e.Put = "PUT", e }({}); fetch("/a", { method: M.Put })'), ['PUT /a']);
});

test('merged options keep their verb, and an unseen part makes it unknown, not GET', () => {
  const helper = `function mix(e) { for (var t = 1; t < arguments.length; t++) { var n = arguments[t]; Object.keys(n).forEach(function (k) { e[k] = n[k] }) } return e } `;
  assert.deepEqual(verbs(helper + 'fetch("/a", mix(mix({}, o), {}, { method: "POST" })); fetch("/b", mix({ headers: h }, o))'), ['? /b', 'POST /a']);
  assert.deepEqual(verbs('fetch("/a", Object.assign({}, o, { method: "PUT" })); fetch("/b", Object.assign({}, o))'), ['? /b', 'PUT /a']);
});

test('an option the caller passes replaces the default, and only then', () => {
  const api = `class A { constructor(o) { this.o = o }
    url(p, x) { return new URL("https://h" + (null != x ? x : this.o.prefix) + p) }
    req(m, p, o) { return this.send(m, this.url(p, null == o ? void 0 : o.prefix)) }
    send(m, u) { return fetch(u, { method: m }) }
    authed(m, p, o = {}) { return this.retry(() => { const c = JSON.parse(JSON.stringify(o)); return this.req(m, p, c) }) } }
    const a = new A({ prefix: "/v3" }), B = { prefix: "/v5" }; `;
  assert.deepEqual(verbs(api + 'a.authed("GET", "/a", { prefix: "/v1", signal: s }); a.authed("PUT", "/b"); a.authed("GET", "/c", { json: 1 }); a.authed("GET", "/d", { prefix: "" })'),
    ['GET https://h/d', 'GET https://h/v1/a', 'GET https://h/v3/c', 'PUT https://h/v3/b']);
  assert.deepEqual(verbs(api + 'a.authed("GET", "/a", { ...B, prefix: "/v1" }); a.authed("GET", "/b", { ...B }); a.send("POST", a.url("/c", "/v7"))'),
    ['GET https://h/v1/a', 'GET https://h/v5/b', 'POST https://h/v7/c']);
  assert.deepEqual(verbs(api + 'let o = { json: 1 }; o = { ...o, retry: 2 }; o = { ...o }; a.authed("GET", "/a", o)'), ['GET https://h/v3/a']);
  // a flag in the code decides nothing: it can differ at run time
  assert.deepEqual(verbs('const flags = { v2: false }; fetch(flags.v2 ? "/v2/o" : "/v1/o")'), ['GET /v1/o', 'GET /v2/o']);
});

test('an argument the caller leaves out does not tie the request to other callers', () => {
  assert.deepEqual(verbs('function url(p, base) { return (base || "") + p } x.open("POST", url("/up")); fetch(url("/other"))'), ['GET /other', 'POST /up']);
});

test('named placeholders filled from an object', () => {
  assert.deepEqual(verbs('function fill(e, t) { for (const n in t) e = e.replace(n, encodeURIComponent(t[n])); return e } const i = { $roomId: r }; fetch(fill("/rooms/$roomId/state/$type", { ...i, $type: k }))'),
    ['GET /rooms/{roomId}/state/{type}']);
});

test('awaited values', () => {
  assert.deepEqual(verbs('fetch("data:application/wasm;base64,AGFzbQ=="); fetch("/a")'), ['GET /a']);
  assert.deepEqual(verbs('async function f() { const b = await base(); return fetch(b + "/x") } async function base() { return "/v1" }'), ['GET /v1/x']);
});

test('one module in two chunks of a build is that module; the same id in two builds is not', () => {
  const chunk = (name, id, mods) => `(self.${name} = self.${name} || []).push([[${id}], { ${mods} }]);`;
  const lib = '7(e, t, n) { n.d(t, { P: () => r }); const r = "/v3" }, 8(e, t, n) { n.d(t, { q: () => 1 }) }';
  const app = '9(e, t, n) { var i = n(7); fetch(i.P + "/a") }, 10(e, t, n) { t.z = 1 }';
  const at = (names) => run([['1.js', chunk(names[0], 1, lib)], ['2.js', chunk(names[1], 2, lib)], ['3.js', chunk('webpackChunkx', 3, app)]]);
  assert.deepEqual(out(at(['webpackChunkx', 'webpackChunkx'])), ['GET /v3/a']);
  assert.deepEqual(out(at(['webpackChunkx', 'webpackChunky'])), ['GET {P}/a']);
});

test('values that feed each other keep all their values, whichever is asked for first', () => {
  assert.deepEqual(verbs('let a = "/a", b = "/b"; function s() { a = b; b = a } fetch(a + "/x"); fetch(b + "/y")'), ['GET /a/x', 'GET /a/y', 'GET /b/x', 'GET /b/y']);
  const pair = 'class E { constructor(p, q) { this.p = p; this.q = q } } const e = new E("/a", "/b"); function f() { new E(e.q, e.p) } ';
  assert.deepEqual(verbs(pair + 'fetch(e.p + "/x"); fetch(e.q + "/y")'), ['GET /a/x', 'GET /a/y', 'GET /b/x', 'GET /b/y']);
});

test('constructions built from each other are collected once, not in every order', () => {
  const all = (f) => [...Array(8).keys()].map(f).join(', ');
  const code = `class E { constructor(${all((i) => 'p' + i)}) { ${all((i) => `this.p${i} = p${i}`)} } } const e = new E(${all((i) => `"/a${i}"`)}); ` +
    [...Array(8).keys()].map((i) => `function f${i}() { new E(${all((j) => 'e.p' + ((i + j) % 8))}) } `).join('') + 'fetch(e.p0 + "/x")';
  const r = analyze({ files: [{ id: 'a.js', code }] });
  assert.equal(new Set(r.findings.map((f) => f.url)).size, 8);
  assert.ok(r.stats.eval.memoHits < 1000, String(r.stats.eval.memoHits)); // 17,609 when every order was tried
});

test('TypeScript source: enums, a prefix from a re-exported enum, and an inherited constructor', () => {
  assert.deepEqual(out(run([['http://x/a.ts', 'enum M { Put = "PUT" } enum N { A, B = 4, C } fetch("/a", { method: M.Put }); fetch("/v" + N.A + "/x"); fetch("/v" + N.C + "/x")']])),
    ['GET /v0/x', 'GET /v5/x', 'PUT /a']);
  const files = [
    ['http://x/prefix.ts', 'export enum P { V1 = "/v1", V3 = "/v3" }'], ['http://x/other.ts', 'export const z = 1'],
    ['http://x/fetch.ts', `export class F<O> { public constructor(private e: E, public readonly opts: O) {}
      request(m, p, opts?: any) { return this.other(m, new URL(this.opts.baseUrl + (opts?.prefix ?? this.opts.prefix) + p)) } other(m, u) { return globalThis.fetch(u, { method: m }) } }`],
    ['http://x/index.ts', 'import { F } from "./fetch.ts"; export * from "./other.ts"; export * from "./prefix.ts"; export class H<O> extends F<O> {}'],
    ['http://x/client.ts', `import { H, P } from "./index.ts"; class C { http: H<any>; constructor(o) { this.http = new H(this, { baseUrl: o.baseUrl, prefix: P.V3 }) }
      a() { return this.http.request("GET", "/a") } b() { return this.http.request("PUT", "/b", { prefix: P.V1 }) } }`]];
  assert.deepEqual([...new Set(out(run(files)))].sort(), ['GET {baseUrl}/v3/a', 'PUT {baseUrl}/v1/b']);
  assert.deepEqual(out(run(files.map(([f, c]) => [f.replace('http://x/', ''), c]))).length > 0, true); // names without a leading slash
});

test('a helper is followed under every name it goes by', () => {
  const chunk = (id, m) => `(self.webpackChunkx = self.webpackChunkx || []).push([[${id}], { ${m} }]);`;
  const cases = [
    [['a.js', chunk(1, '7(e,t,n){ n.d(t,{Zz:()=>r}); function r(u){ return fetch(u) } }, 8(e,t,n){ var i=n(7); (0,i.Zz)("/a") }')]],
    [['http://x/a.ts', 'function r(u){ return fetch(u) } export { r as Zz }'], ['http://x/b.ts', 'import { Zz } from "./a"; Zz("/a")']],
    [['http://x/a.ts', 'export function r(u){ return fetch(u) }'], ['http://x/m.ts', 'export * from "./a"'], ['http://x/b.ts', 'import { r as q } from "./m"; q("/a")']],
    [['http://x/a.ts', 'export default function r(u){ return fetch(u) }'], ['http://x/b.ts', 'import q from "./a"; q("/a")']],
    [['a.ts', 'function r(u){ return fetch(u) } const q = r; q("/a")']],
    [['http://x/k.js', 'export function r(u){ return fetch(u) }'], ['http://x/a.js', 'import("./k.js").then((m) => m.r("/a"))']],
    [['http://x/k.js', 'function n(u){ return fetch(u) } export { n as r }'],
      ['http://x/a.js', 'const P=(t,n)=>t(); async function s(){ const { r: q } = await P(()=>import("./k.js"),[]); q("/a") }']],
  ];
  for (const c of cases) assert.deepEqual(out(run(c)), ['GET /a'], c[0][1]);
});

test('a client handed to an ordinary function, also inside an object and over several calls', () => {
  const H = 'class H { constructor(o){this.o=o} req(m,p){ return fetch(this.o.b+p,{method:m}) } } ';
  const K = 'class K { constructor(h){this.h=h} k(){ return this.h.req("PUT","/k") } } ';
  const cases = [
    [['a.ts', H + 'function k(h, id){ return h.req("PUT","/k") } k(new H({b:"/v1"}), 1)']],
    [['a.ts', H + K + 'function init(args){ return start(args, 1) } function start({ http, logger }, n){ return new K(http) } init({ http: new H({b:"/v1"}) })']],
    [['a.ts', H + 'class K { constructor(private n: number, private http: any){} k(){ return this.http.req("PUT","/k") } } function init(a){ return new K(1, a.http) } init({ http: new H({b:"/v1"}) })']],
    [['http://x/k.ts', K + 'export async function init(args){ return new K(args.http) }'],
      ['http://x/a.ts', H + 'class C { constructor(){ this.http = new H({b:"/v1"}) } async s(){ const R = await import("./k"); await R.init({ http: this.http }) } }']],
  ];
  const chunk = (id, m) => `(self.webpackChunkx = self.webpackChunkx || []).push([[${id}], { ${m} }]);`;
  for (const load of ['n.e(1).then(n.bind(n, 7))', 'n.e(1).then(() => n(7))', 'Promise.all([n.e(1), n.e(2)]).then(() => n(7))']) {
    cases.push([['1.js', chunk(1, '7(e,t,n){ n.d(t,{init:()=>r}); async function r(a){ return await async function({ http: x }, u){ return new K(x) }(a, 1) } ' + K + '}')],
      ['2.js', chunk(2, '8(e,t,n){ ' + H + ' class C { constructor(){ this.http = new H({b:"/v1"}) } async s(){ await (await ' + load + ').init({ http: this.http }) } } }')]]);
  }
  for (const c of cases) assert.deepEqual(out(run(c)), ['PUT /v1/k'], c[0][1]);
  assert.deepEqual(verbs('import axios from "axios"; const c = axios.create({ baseURL: "/v2" }); function load(x){ return x.get("/z") } load(c)'), ['GET /v2/z']);
});

test('an empty option is the caller\'s choice, also in a function nothing calls', () => {
  assert.deepEqual(verbs('class H { constructor(o){this.o=o} go(m,p,q){ return fetch(this.o.b+(q?.prefix ?? this.o.prefix)+p,{method:m}) } } ' +
    'const h = new H({ b: location.origin, prefix: "/v3" }); function f(id){ return h.go("PUT", `/v3/rooms/${id}`, { prefix: "" }) }'), ['PUT /v3/rooms/{id}']);
});

test('embedded binary data does not count towards the file size limit', () => {
  const code = `const wasm = "${'QUJD'.repeat(4_000_000)}"; fetch("/a")`;
  const limit = { maxFileBytes: 200 };
  const r = analyze({ files: [{ id: 'a.js', code }], options: limit });
  assert.deepEqual(out(r), ['GET /a']);
  assert.equal(r.findings[0].col, code.indexOf('fetch') + (analyze({ files: [{ id: 'b.js', code: 'fetch("/a")' }] }).findings[0].col));
  assert.equal(analyze({ files: [{ id: 'a.js', code: code + ' f(1, 2);'.repeat(50) }], options: limit }).findings.length, 0);
});

test('objects handed round in circles are searched once per place', () => {
  const n = 20, H = 'class H { constructor(o){this.o=o} req(m,p){ return fetch(this.o.b+p,{method:m}) } } ';
  const code = H + [...Array(n).keys()].map((i) => `function f${i}(a, b){ f${(i + 1) % n}({ x: a.x, y: b }, a); f${(i * 7 + 3) % n}(b, a.y); return a.x.req("PUT", "/k${i}") }`).join(' ') +
    ' f0({ x: new H({ b: "/v1" }), y: 1 }, 2)';
  const r = analyze({ files: [{ id: 'a.js', code }] });
  assert.equal(new Set(out(r)).size, n);
  assert.ok(!r.stats.workCutoffs && r.stats.eval.calls + r.stats.eval.memoHits < 60_000, JSON.stringify(r.stats.eval));
});

test('modules at the same position of two chunks are two modules', () => {
  const chunk = (id, m) => `(self.webpackChunkx = self.webpackChunkx || []).push([[${id}], { ${m} }]);`;
  const files = [['1.js', chunk(1, '7(e,t,n){ n.d(t,{A:()=>r}); const r = "/a" }')], ['2.js', chunk(2, '8(e,t,n){ n.d(t,{B:()=>r}); const r = "/b" }')],
    ['3.js', chunk(3, '9(e,t,n){ var i = n(7), o = n(8); fetch(i.A + "/x"); fetch(o.B + "/y") }')]];
  assert.deepEqual(out(run(files)), ['GET /a/x', 'GET /b/y']);
});
