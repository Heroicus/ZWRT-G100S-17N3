#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Zero-Dependency Frontend Builder & Hard Budget Enforcer
// Uses strictly Node.js built-ins (fs, path, zlib, child_process, url).

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, '..');
const SRC_DIR = path.join(WEB_ROOT, 'src');

const FIRST_SCREEN_BUDGET_BYTES = 96 * 1024; // 98,304 B gzip
const FULL_SITE_BUDGET_BYTES = 256 * 1024;   // 262,144 B gzip

const FIRST_SCREEN_REL_PATHS = new Set([
  'index.html',
  'styles/app.css',
  'main.js',
  'lib/ui-kit.js',
  'lib/icons.js',
  'lib/app-icons-map.js',
  'lib/store.js',
  'lib/api.js',
  'lib/sse.js',
  'lib/router.js',
  'shell/app-shell.js',
  'views/overview/index.js',
  'assets/app-icons.webp',
]);

function parseOutDir(argv) {
  const idx = argv.indexOf('--out');
  if (idx >= 0 && argv[idx + 1]) {
    return path.resolve(argv[idx + 1]);
  }
  return path.join(WEB_ROOT, 'dist');
}

// Conservative string/template-safe CSS minifier
function minifyCss(css) {
  let out = '';
  let i = 0;
  const n = css.length;
  let quote = '';
  while (i < n) {
    const ch = css[i];
    const next = css[i + 1];
    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < n) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === quote) quote = '';
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < n && !(css[i] === '*' && css[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out
    .replace(/\r?\n+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .replace(/\s*([{}:;,>~])\s*/g, '$1')
    .replace(/;}/g, '}')
    .trim();
}

// Conservative HTML minifier preserving inline SVG data URIs and script/link attributes
function minifyHtml(html) {
  return html
    .replace(/<!--[\s\S]*?-->/g, '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .join('\n')
    .trim() + '\n';
}

// Safe JS comment/blank-line stripper that never alters string or template literals
function minifyJs(src) {
  const lines = src.split(/\r?\n/);
  const out = [];
  let inBlockComment = false;
  let inTemplate = false;

  for (const rawLine of lines) {
    if (inTemplate) {
      out.push(rawLine);
      // Track unescaped backtick toggles inside multiline template
      let escaped = false;
      for (let i = 0; i < rawLine.length; i++) {
        const ch = rawLine[i];
        if (escaped) {
          escaped = false;
          continue;
        }
        if (ch === '\\') {
          escaped = true;
          continue;
        }
        if (ch === '`') inTemplate = !inTemplate;
      }
      continue;
    }

    const trimmed = rawLine.trim();
    if (inBlockComment) {
      const end = trimmed.indexOf('*/');
      if (end >= 0) {
        inBlockComment = false;
        const rest = trimmed.slice(end + 2).trim();
        if (rest) out.push(rest);
      }
      continue;
    }

    if (!trimmed || trimmed.startsWith('//')) continue;
    if (trimmed.startsWith('/*')) {
      const end = trimmed.indexOf('*/', 2);
      if (end >= 0) {
        const rest = trimmed.slice(end + 2).trim();
        if (rest) out.push(rest);
      } else {
        inBlockComment = true;
      }
      continue;
    }

    out.push(trimmed);
    // Detect if this line opened an unclosed template literal
    let quote = '';
    let escaped = false;
    for (let i = 0; i < trimmed.length; i++) {
      const ch = trimmed[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\' && (quote || inTemplate)) {
        escaped = true;
        continue;
      }
      if (!quote && ch === '`') {
        inTemplate = !inTemplate;
      } else if (!inTemplate) {
        if (!quote && (ch === "'" || ch === '"')) quote = ch;
        else if (quote && ch === quote) quote = '';
        else if (!quote && ch === '/' && trimmed[i + 1] === '/') break;
      }
    }
  }
  return out.join('\n') + '\n';
}

function walkFiles(dir, baseDir = dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, baseDir));
    } else if (entry.isFile()) {
      out.push({ full, rel: path.relative(baseDir, full).split(path.sep).join('/') });
    }
  }
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

function build(outDir) {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const inputs = [
    { full: path.join(WEB_ROOT, 'index.html'), rel: 'index.html' },
    ...walkFiles(SRC_DIR),
  ];

  const entries = [];
  let firstRaw = 0;
  let firstGz = 0;
  let totalRaw = 0;
  let totalGz = 0;

  for (const item of inputs) {
    if (!fs.existsSync(item.full)) continue;
    const ext = path.extname(item.rel).toLowerCase();
    const rawBuf = fs.readFileSync(item.full);
    let outBuf = rawBuf;

    if (ext === '.js' || ext === '.mjs') {
      outBuf = Buffer.from(minifyJs(rawBuf.toString('utf8')), 'utf8');
    } else if (ext === '.css') {
      outBuf = Buffer.from(minifyCss(rawBuf.toString('utf8')), 'utf8');
    } else if (ext === '.html') {
      outBuf = Buffer.from(minifyHtml(rawBuf.toString('utf8')), 'utf8');
    }

    const dstPath = path.join(outDir, item.rel);
    fs.mkdirSync(path.dirname(dstPath), { recursive: true });
    fs.writeFileSync(dstPath, outBuf);

    if (ext === '.js' || ext === '.mjs') {
      execFileSync(process.execPath, ['--input-type=module', '--check'], {
        input: outBuf,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    }

    const gzBuf = zlib.gzipSync(outBuf, { level: 9 });
    fs.writeFileSync(`${dstPath}.gz`, gzBuf);

    const isFirst = FIRST_SCREEN_REL_PATHS.has(item.rel);
    totalRaw += outBuf.length;
    totalGz += gzBuf.length;
    if (isFirst) {
      firstRaw += outBuf.length;
      firstGz += gzBuf.length;
    }

    entries.push({
      path: item.rel,
      first_screen: isFirst,
      raw_bytes: outBuf.length,
      gzip_bytes: gzBuf.length,
    });
  }

  const firstOk = firstGz <= FIRST_SCREEN_BUDGET_BYTES;
  const totalOk = totalGz <= FULL_SITE_BUDGET_BYTES;

  const manifest = {
    schema_version: '4.0.0',
    package: 'ferro-web',
    budgets: {
      first_screen_gzip_max_bytes: FIRST_SCREEN_BUDGET_BYTES,
      full_site_gzip_max_bytes: FULL_SITE_BUDGET_BYTES,
    },
    totals: {
      file_count: entries.length,
      first_screen_raw_bytes: firstRaw,
      first_screen_gzip_bytes: firstGz,
      full_site_raw_bytes: totalRaw,
      full_site_gzip_bytes: totalGz,
      first_screen_passed: firstOk,
      full_site_passed: totalOk,
    },
    files: entries,
  };

  fs.writeFileSync(path.join(outDir, 'build-manifest.json'), JSON.stringify(manifest, null, 2) + '\n');

  console.log('[ferro-web] Build complete:', outDir);
  for (const e of entries) {
    const tag = e.first_screen ? '[first]' : '[lazy ]';
    console.log(`  ${tag} ${e.path.padEnd(32)} raw=${String(e.raw_bytes).padStart(6)} B  gz=${String(e.gzip_bytes).padStart(5)} B`);
  }
  console.log(
    `[ferro-web] First-screen: ${firstGz} B (${(firstGz / 1024).toFixed(2)} KiB) / 96.00 KiB -> ${firstOk ? 'PASS' : 'FAIL'}`
  );
  console.log(
    `[ferro-web] Full-site   : ${totalGz} B (${(totalGz / 1024).toFixed(2)} KiB) / 256.00 KiB -> ${totalOk ? 'PASS' : 'FAIL'}`
  );

  if (!firstOk || !totalOk) {
    process.exitCode = 1;
  }
  return manifest;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  build(parseOutDir(process.argv.slice(2)));
}

export { build, minifyCss, minifyJs, minifyHtml, FIRST_SCREEN_BUDGET_BYTES, FULL_SITE_BUDGET_BYTES };
