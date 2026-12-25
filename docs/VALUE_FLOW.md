# URL value-flow analysis

Specification of the analysis in `analysis/` (Node.js sidecar, Babel parser) as implemented. Everything below is
what the code does today; the "limits" section says what it cannot do. Source files are named in brackets.

## 1. Problem

Client code rarely contains an endpoint as one string literal. The URL a request goes to is assembled from a base
read from a config object, a path from a helper, a resource name passed by the caller and an id:

```ts
this.http.get(`${environment.api}/orders/${id}`)
fetch(this.reportsBase + 'generate/' + type)
api.get('permits')            // api.get(path) { return this.http.get(this.getBase() + path) }
```

The analysis computes, for the URL argument of every HTTP *sink*, a finite set of **templates**: literal text
interleaved with **holes** for the parts that cannot be known statically. It does this over the whole program
(all bundles and all source-map sources the scanner fetched), across module boundaries, without running it.

## 2. Abstract domain [`values.js`]

* A **part** is `lit(s)` or `hole(cls, name)`. Hole classes say *why* a piece is unknown:
  `param` (a function parameter; may be substituted at call sites), `unknown` (unresolved name/property/call),
  `origin` (the page origin: `location.origin`, `document.baseURI`), `env` (build-time environment:
  `process.env.X`, `import.meta.env.X`), `runtime` (data that exists only while running: storage, DOM).
* A **template** is a sequence of parts, normalised (adjacent literals merged, empty literals dropped).
* An **abstract value (AV)** is a set of at most `K = 8` templates plus a set of *references* to non-string
  things the analysis follows: object literals, array literals, functions, classes, class instances, module
  namespaces, constructor-function instances, and native objects (libraries, `location`, `process.env`, HTTP-client
  types). When a set would exceed `K` further templates are dropped and the value is flagged `widened`.
* Join is set union (templates deduplicated by structure); concatenation is the cross product of the operands'
  templates (a non-string operand contributes an `unknown` hole named after it).

## 3. Evaluation [`evaluator.js`]

Flow-insensitive: the value of a variable is the union of everything assigned to it, so the result over-approximates
the strings that can occur. Context-sensitive only for calls.

| Expression | Value |
|---|---|
| string / number / boolean literal | that text |
| template literal, `a + b` on strings | concatenation of the parts |
| `a \|\| b`, `a ?? b`, `a && b`, `c ? a : b` | join of the branches |
| identifier | join of: the declarator's initialiser, every later `=`, `+=` (concatenation), `\|\|=`/`??=` assignment, a destructuring path (`const {a, b: {c}} = init`), a function/class declaration |
| function parameter | `hole(param, name, fn, index)`, or the argument value when evaluated under a call; a TypeScript type annotation naming a class adds an instance of that class |
| `obj.p`, `obj["p"]` | property `p` of every object the receiver may be: object-literal properties (including spreads, getters), properties assigned later (`obj.p = v`), array elements by index |
| `obj[k]`, key unknown | every value the object or array holds |
| `this.p` | in a class: fields, getters, constructor parameter properties (`constructor(private http: HttpClient)`), every `this.p = v` in the class, then the superclass; in an ES5 constructor function: `this.p = v` in the function and `F.prototype.m = fn` |
| `f(args)`, `o.m(args)` | the callee's `return` expressions evaluated with the parameters bound to the argument values (depth ≤ 5, memoised per `(function, arguments)`, recursion yields an `unknown` hole) |
| `new C(...)` | an instance of `C` (class) or of the constructor function |
| constructor parameter | the union of what every `new C(...)` and `super(...)` in the input passes (also through an inherited constructor and `constructor(...a) { super(...a) }`); a value that is only data stays a hole; without such a call, the parameter hole. Values that depend on each other (`new C(other.x)`) are collected once, and a value computed inside such a loop is reused only until the loop is done, so the result does not depend on which request is asked about first |
| `{...a, ...b}`, `Object.assign(a, b)`, Babel's and esbuild's object-spread helper | one object literal with those spreads |
| `(function (e) { e.V1 = "/v1" })(E \|\| (E = {}))` and the returning forms | the object `E`: compiled TypeScript enums and namespaces |
| `enum P { V3 = "/v3" }` in TypeScript source | `var P = { V3: "/v3" }`; a member without a value is the previous one plus one |
| `fill("/rooms/$id", {$id: x})` | when a function returns its string and an object argument has keys starting with `$`, `:` or `{` that occur in it: the string with those keys replaced |
| `await x`, `JSON.parse(JSON.stringify(x))`, `structuredClone(x)` | `x` |
| `import {x} from './m'`, `require('./m')`, webpack `__webpack_require__(id)` | the module's export `x` (ES named/default/`export *`/re-export, CommonJS `exports.x` / `module.exports`, webpack `exports.x`, `r.d(exports, {x: () => v})`, `Object.defineProperty(exports, 'x', {get})`) |
| Angular compiled DI | `Cls.ɵfac = function (t) { return new (t \|\| Cls)(ɵɵinject(A), ...) }`: constructor parameter *i* is an instance of the *i*-th injected class |
| `location.origin`, `document.baseURI` | `origin` hole |
| `process.env.X`, `import.meta.env.X` | `env` hole named `X` |
| `localStorage.getItem(k)` | `runtime` hole |
| `axios.create({baseURL})`, `ky.create({prefixUrl})` | a client instance carrying the base |
| `s.concat`, `trim`, `toString`, `String(x)`, `encodeURIComponent(x)`, `[..].join(sep)`, `s.replace(lit, lit)` | applied exactly when the operands are known; otherwise `unknown` |

**Options and their defaults.** The rules above join both sides of `opts.prefix ?? "/v3"`, which would report two API
versions for one request. When a request has more than one possible URL, it is evaluated again with the parameters of
every wrapper on its call chain set to what that chain passes, a missing argument included (`exactUrls` in
[`sinks.js`]). There `??`, `||`, `c ? a : b` with a null or truth test, parameter defaults and overridden object
properties choose one side, but only when the caller's own argument decides it: a flag that is `false` in the code may
be different at run time, so it keeps both. If the second evaluation does not settle the URL, the first one's stays.

**Modules.** Import specifiers resolve among the input files by relative path (with extensions and `index`), then
by unique suffix (path aliases, `baseUrl`), preferring the file closest to the importer. A webpack bundle is
recognised by its module table (an object or array of functions with `(module, exports, require)` parameters, or
`__webpack_modules__[id] = fn` assignments) and each function is analysed as a module; `require(id)` resolves to
the module function with that key in the same table, else to the unique one across all tables [`modules.js`].

Dynamic imports count as imports: `import("./m")`, webpack's `n.e(1).then(n.bind(n, 7))`, and Vite's
`load(() => import("./m.js"))`.

**Embedded data.** A file over 6 MB is skipped, but WebAssembly, fonts and images stored in it as base64 do not count
towards its size [`cli.js`].

## 4. Sinks and methods [`sinks.js`]

A fixed list; nothing is recognised by the name of a variable.

**A verb is reported only when the code shows it** [`method.js`]. The options object is evaluated like any other
value: through constants, conditional expressions, spreads, destructured parameters and wrappers. GET is reported when
no options are passed or when every option is visible and none is a method. If the options come from somewhere the
analysis cannot see, `method` is `null`, never GET. A verb that is a wrapper's parameter is filled in per call site.

| Sink | Method |
|---|---|
| `fetch(url, init)`, `new Request(url, init)`, `window.fetch` | `init.method`; GET when `init` is absent or visibly has none; else unknown |
| `x.open(method, url)` | the first argument, which must evaluate to HTTP verbs |
| `new WebSocket(url)` / `new EventSource(url)` / `navigator.sendBeacon(url)` | WS / GET / POST |
| a function imported from an HTTP package (axios, ky, got, superagent, ofetch, …), and `.get/.post/.put/.patch/.delete/.head/.options/.request` on it | the verb, or `config.method` |
| the same verbs on a value typed `HttpClient`, `Http`, `AxiosInstance`, …, on `$http`, `$`/`jQuery`, on an `axios.create()` instance (base URL prepended) | the verb |
| `$.ajax(config)`, `axios(config)`, `http.request(config)` | `config.method` / `config.type` |
| `useFetch(url, opts)`, `$fetch(url, opts)` (Nuxt) | as for `fetch` |
| `useSWR(url)` | unknown: the request is made by a fetcher defined elsewhere |
| the same verbs on a receiver of **unknown type** | accepted only when the first argument is URL-shaped (starts with `/` or a scheme, or a hole followed by a `/path`); `map.get('key')` is not a sink |

**Base URLs.** `create({baseURL})` and `client.defaults.baseURL = X` are joined with the path using exactly one
slash. A base that cannot be resolved (`window.API_URL`) stays as a named hole and is reported in `base`, so the path
is kept and the service can be named later. `new URL(path, base)` follows the browser's rules; `.href` and
`.toString()` give the same value back. `create(options)` with unseen options gets a `{baseURL}` hole.

**Single-file components.** In `.vue` and `.svelte` files the `<script>` blocks are analysed, at their original line
numbers. Requests written inside a template are not.

Separate passes recognise operations the code *declares*: GraphQL resolver maps (`{Query: {name() {}}}`), `@Query` /
`@Mutation` decorators and SDL text [`graphql.js`]; RTK Query `createApi` endpoints (`baseUrl` joined with the
`query()` result) [`rtk.js`]; and Next.js route files (`app/**/route.ts`, `pages/api/**`) whose URL comes from
the file path by convention and are therefore flagged *inferred* [`nextroutes.js`].

## 5. Wrappers [`sinks.js`]

If a template contains a `param` hole of the enclosing function *F*, *F* is a derived sink: its call sites are
looked up, then confirmed by evaluating the callee to *F*; the arguments are evaluated and
substituted for the holes, and the result is processed as a new sink hit; if it still holds a parameter of the
caller the chain continues (depth ≤ 8, ≤ 5,000 call sites per function; reaching either is counted and marks the
run partial). Each call site is expanded once. Wrappers taking one object, `request({url, method})`, work the same way:
the hole names the property.

**Under which names a function is looked up** [`callers.js`]. A function is followed through renaming exports and imports
(`export { r as Zz }`, `import { r as q }`, `export *`, webpack's `n.d`), variables (`const q = r`), and properties. A call
by plain name, `t(...)`, only counts for the variable `t` of that place: in minified code hundreds of functions are
called `t`.

**Objects that functions are given** [`origins.js`]. `init({ http: this.http })` hands a client to a function, and the
evaluator leaves a parameter as a hole. When the callee of a possible call to *F* stays unknown, a separate search walks
back from it: variable, property, constructor or function parameter, then the arguments of every call that passes it.
Each place is visited once, so objects passed in circles cost nothing extra. At most 1,000 places per question
(`originCutoffs`). It returns functions, instances and HTTP clients only, never text. It runs for real requests, not for
calls that merely look like one.

* **Substitution rule.** An argument is substituted only if it supplies structure: not a hole, not a number, not a
  UUID. Data arguments stay holes, so `getUser(5)` yields `/api/users/{id}`, not `/api/users/5`.
* **Uncalled wrappers** are reported with their holes (`uncalled: true`), because the function is still something
  the client can do, **except generic request helpers**: a URL that is exactly a *configured base* (a URL literal
  in an object property, class field or variable initialiser) followed by a bare parameter says nothing about an
  endpoint and is dropped (`genericWrappers` in the statistics).
* **Partial URLs.** `{unresolved}{id}/x` (two holes before the first literal) is dropped: which hole is the base
  cannot be told. A single leading hole followed by `/path` is reported with `base` set.

## 6. Output

One finding per (sink, method, URL template): file, line, column, sink kind, `method` (null = unknown), `url`
(holes rendered `{name}`), `base` (the unresolved leading piece, if any), hole classes, whether the sink is a known
HTTP API or only URL-shaped, library, wrapper chain (`via`), `uncalled`, request parameter names (keys of the body,
`params` option, `HttpParams`/`URLSearchParams` chains, `JSON.stringify` argument), and `auth` (an
Authorization-style header at the sink). The scanner records each as evidence of type `VALUEFLOW_SINK`.
The report maps this header signal to `auth_header_observed`. Server enforcement remains unknown.
The bridge counts cumulative distinct finding keys in `received` and accepted sightings in `recorded`.
Both can differ from the number of final report rows. Inspect `partial`, `failed`, `skipped`,
`corpus_skipped_bytes`, `skippedBytes`, `depthCutoffs`, `siteCutoffs`, `workCutoffs`, `unknownUrls` and
`widenedFindings` before comparing runs. `rejected` lists every finding the scanner then dropped, with the rule.

### 6.1 Parameters (`request_info.js`)
Names only. Sources: object-literal keys of the body argument and of the `params` / `data` / `body` options,
`HttpParams` / `URLSearchParams` / `FormData` chains (also through a constant variable), `JSON.stringify(x)`, and
the members of a declared TypeScript `interface` / object type used as the parameter type. When a request helper
passes its own parameter on (`post(name, body) { return http.post(url + name, body) }`), the sink records a *flow*
(function, parameter index, mode) and each call site completes the list from the argument it passes
(`carryInfo`); flows chain through nested helpers.

### 6.2 String-array de-obfuscation (`deobf.js`)
Before indexing, a file is checked for the layout that javascript-obfuscator (and look-alikes) produce: a function
returning a literal string array and overwriting itself, a decoder reading it with an index offset (plain, base64
with the obfuscator's alphabet, or RC4 with a key argument), a rotation IIFE whose loop compares a `parseInt`
checksum with a target, and wrapper functions / aliases in front of the decoder. The rotation is replayed with an
evaluator for numeric constants, `+ - * / %`, `parseInt` and calls to the decoder / wrappers; every call with
constant arguments is then rewritten to its string. Nothing from the target is executed; unrecognised layouts are
left untouched. Control-flow proxies are handled by the ordinary evaluator: properties assigned one by one to a
local object literal, forwarding helpers `function (f, a, b) { return f(a, b) }`.

## 7. Soundness, precision and limits

* **Not sound.** Unresolvable by construction: `eval`/`new Function`, string arrays whose decoder is not one of the three recognised kinds, reflection and computed property *writes*,
  URLs fetched from the server at run time, calls through arrays of functions or higher-order plumbing deeper
  than the call-depth bound, values that depend on user input. These become holes (or are missed).
* **Bounded.** `K = 8` templates per value; call depth 5; wrapper chain depth 8; 5,000 call sites per wrapper;
  expression depth 350; 300,000 evaluation steps per request call (`workCutoffs`), which unlike the time limit gives
  the same result on every machine. A property whose assignments read the property itself is followed 3 deep.
  The same limit reached on a call that only looks like a request is counted in `shapeWorkCutoffs` and does not make the
  run partial. The sidecar measures its cooperative deadline from analysis start.
  Parsing can overrun it before the next check. Python also applies a process timeout.
* **Not followed.** A function that is passed as an argument and called there under the parameter's name.
* **Imprecise.** Flow-insensitive (a later assignment is a possible value everywhere); fields are
  context-insensitive, so a class built with two bases reports both for each of its methods; webpack `require` of a key present in several tables resolves
  only when all of them name the same chunk global; two conditions on one flag are not correlated
  (`url(f ? "/a" : "/b", f ? "/v1" : "/v3")` gives four URLs, two of them false); object
  mutation through aliases is not tracked beyond `obj.p = v` on the same binding and `this.p = v`.
* **Type information is read, not computed.** Dependency injection is followed through TypeScript annotations and
  Angular's compiled factory; other DI containers are not modelled.
* **Findings are evidence, not verdicts.** Each carries `known` (an HTTP API was recognised) or *shape-only*,
  and the hole classes; the scanner's scorer decides what to report.

## 8. Complexity and determinism

Parsing and indexing are linear in the input. Binding values are memoised per binding and call results per
(function, argument values); the caps above bound the rest. Measured on a 5.8 MB library bundle: 1.5 s to
parse and analyse. Iteration order follows source order and insertion order only, so a run is deterministic
(the offline regression test compares output across `PYTHONHASHSEED` values). Results are cached by content
(`SHADOW_VF_CACHE`).

## 9. Tests and measured effect

`analysis/test/analyze.test.js` (69 tests: each evaluation rule, each sink family, wrappers across files,
webpack tables, compiled Angular DI, GraphQL, RTK Query, Next routes, parameters and auth, deep chains, time
budget); `tests/test_valueflow.py` (bridge, cache, missing sidecar); the offline SPABench regression tests.
On SPABench v3 (a **development** set for this scanner), removing the analysis costs 0.19 recall and 0.26 method
recall (macro over the five apps, leave-one-out ablation); every older regex extractor is individually dispensable
there. These are development-set numbers, not an evaluation.
