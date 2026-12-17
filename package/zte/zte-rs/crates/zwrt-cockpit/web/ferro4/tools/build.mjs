// SPDX-License-Identifier: GPL-2.0-only
import { build } from 'esbuild';
import { copyFile, mkdir, readdir, rm, stat } from 'node:fs/promises';

await mkdir('dist', { recursive: true });
for (const f of await readdir('dist')) {
  if (/^(?:app|chunks-[A-Z0-9]+)\.js$/.test(f)) await rm('dist/' + f);
}
const { metafile } = await build({
  entryPoints: { app:'src/entry.mjs' }, outdir:'dist', bundle:true, splitting:true, format:'esm',
  chunkNames:'chunks-[hash]', minify:true, charset:'utf8', target:'es2022', legalComments:'inline',
  define:{ 'process.env.NODE_ENV':'"production"' }, metafile:true,
});
await copyFile('index.html', 'dist/index.html');
await copyFile('src/ui.css', 'dist/app.css');
const shell = new Set(['dist/index.html','dist/app.css']);
const home = new Set(shell);
function visit(path) {
  if (home.has(path)) return;
  home.add(path);
  for (const node of metafile.outputs[path].imports) if (!node.external && node.kind !== 'dynamic-import') visit(node.path);
}
visit('dist/app.js');
const count = async (items) => (await Promise.all([...items].map(async (p) => (await stat(p)).size))).reduce((a,b)=>a+b,0);
const core = new Set([...shell, ...Object.keys(metafile.outputs)]);
const rawHome = await count(home);
const rawCore = await count(core);
if (rawHome > 307200 || rawCore > 409600) throw new Error('raw asset budget exceeded: ' + rawHome + '/' + rawCore);
console.log(JSON.stringify({ rawHome, rawCore, home:[...home].sort(), assets:[...core].sort() }));
