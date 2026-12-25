// GraphQL operations that the code itself declares:
//   resolver maps   { Query: { getUser() {...} }, Mutation: {...}, Subscription: {...} }
//   decorators      @Query() / @Mutation() / @Subscription() on class methods (NestJS style)
//   SDL text        type Query { getUser(id: ID!): User }   (string and template literals)
// The operation's URL is the GraphQL endpoint (chosen by the caller) plus "#name".

import * as t from '@babel/types';

const TYPES = new Set(['Query', 'Mutation', 'Subscription']);
const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SDL_HINT = /\btype\s+(Query|Mutation|Subscription)\b/;
const SDL_BLOCK = /\b(?:extend\s+)?type\s+(Query|Mutation|Subscription)\b[^{]*\{([^}]*(?:\([^)]*\)[^}]*)*)\}/g;
const SDL_FIELD = /(?:^|[\s,])([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|:)/g;

export function graphqlOperations(units, sinks) {
  const add = (unit, node, type, name) => {
    if (!NAME.test(name) || name.startsWith('__')) return;
    const key = ['gql', unit.id, type, name].join('|');
    if (sinks.seen.has(key)) return;
    sinks.seen.add(key);
    sinks.stats.byKind.graphql_operation = (sinks.stats.byKind.graphql_operation || 0) + 1;
    sinks.findings.push({
      file: unit.id, ...unit.loc(node), kind: 'graphql_operation', method: 'GRAPHQL', url: '#' + name, base: null,
      holes: [], known: true, lib: null, via: [], uncalled: false, widened: false,
      graphql: { type: type.toLowerCase(), name },
    });
  };

  const sdl = (unit, node, text) => {
    if (text.length < 15 || !SDL_HINT.test(text)) return;
    SDL_BLOCK.lastIndex = 0;
    let m;
    while ((m = SDL_BLOCK.exec(text))) {
      const body = m[2]
        .replace(/#[^\n]*/g, '')
        .replace(/"{3}[\s\S]*?"{3}/g, '')
        .replace(/\([^)]*\)/g, '(');
      for (const f of body.matchAll(SDL_FIELD)) add(unit, node, m[1], f[1]);
    }
  };

  for (const unit of units) {
    if (!unit.program) continue;
    // plain nodes, not paths: this visits every file in full
    t.traverseFast(unit.program.node, (n) => {
      if (n.type === 'ObjectProperty') {
        const k = n.computed ? null : (n.key.name ?? n.key.value);
        if (!TYPES.has(k) || n.value.type !== 'ObjectExpression') return;
        for (const m of n.value.properties) {
          if (m.type === 'SpreadElement') continue;
          const name = m.computed ? null : (m.key.name ?? m.key.value);
          const isOp = m.type === 'ObjectMethod' || t.isFunction(m.value) || m.value.type === 'ObjectExpression';
          if (name && isOp) add(unit, m, k, name);
        }
      } else if (n.type === 'ClassMethod') {
        for (const d of n.decorators || []) {
          const e = d.expression;
          const callee = e.type === 'CallExpression' ? e.callee : e;
          if (callee.type !== 'Identifier' || !TYPES.has(callee.name) || n.key.type !== 'Identifier') continue;
          let name = n.key.name;
          if (e.type === 'CallExpression') {
            const opts = e.arguments.find((a) => a.type === 'ObjectExpression');
            const nm = opts?.properties.find((q) => q.key && q.key.name === 'name');
            if (nm && nm.value.type === 'StringLiteral') name = nm.value.value;
          }
          add(unit, n, callee.name, name);
        }
      } else if (n.type === 'StringLiteral') sdl(unit, n, n.value);
      else if (n.type === 'TemplateLiteral' && !n.expressions.length) sdl(unit, n, n.quasis.map((q) => q.value.cooked ?? q.value.raw).join(''));
    });
  }
}
