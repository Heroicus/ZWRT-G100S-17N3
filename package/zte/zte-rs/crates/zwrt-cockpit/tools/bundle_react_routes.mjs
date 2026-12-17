// SPDX-License-Identifier: GPL-2.0-only
// Run in the private lockfile stage after TypeScript emits production JSX.
import ts from 'typescript';

const bareReactImports = ['react', 'react-dom/client', 'react/jsx-runtime'];
const bundles = [
  ['react-runtime', 'react-runtime', false],
  ['mount', 'react-home', true],
  ['diagnostics-entry', 'react-diagnostics', true],
  ['product-entry', 'react-settings', true],
  ['login-entry', 'react-login', true],
  ['operations-entry', 'react-operations', true],
];

function linkLocalReact(body, externalReact, entry) {
  const syntax = ts.createSourceFile(entry + '.js', body, ts.ScriptTarget.ESNext, true, ts.ScriptKind.JS);
  const replace = [];
  for (const statement of syntax.statements) {
    if (!ts.isImportDeclaration(statement)) continue;
    const specifier = statement.moduleSpecifier;
    if (!externalReact || !ts.isStringLiteral(specifier) || !bareReactImports.includes(specifier.text)) {
      throw new Error('unexpected module import in ' + entry);
    }
    replace.push(specifier);
  }
  if (externalReact !== Boolean(replace.length) || body.includes('react/jsx-dev-runtime')) {
    throw new Error('unexpected production JSX runtime boundary in ' + entry);
  }
  // Rewrite only compile-time ESM import specifiers, never runtime string literals.
  for (const specifier of replace.reverse()) {
    body = body.slice(0, specifier.getStart(syntax)) + '"/react-runtime.js"' + body.slice(specifier.end);
  }
  return body;
}

for (const [entry, file, externalReact] of bundles) {
  const result = await Bun.build({
    entrypoints: ['./js/' + entry + '.js'],
    format: 'esm',
    target: 'browser',
    env: 'disable',
    minify: true,
    define: { 'process.env.NODE_ENV': '"production"' },
    external: externalReact ? bareReactImports : [],
  });
  if (!result.success || result.outputs.length !== 1) {
    console.error(result.logs);
    throw new Error('could not build route ' + entry);
  }
  const body = linkLocalReact(await result.outputs[0].text(), externalReact, entry);
  await Bun.write('./' + file + '.bundle.js', body);
}
