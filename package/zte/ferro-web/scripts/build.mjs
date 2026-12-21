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
const FULL_SITE_BUDGET_BYTES = 320 * 1024;   // 327,680 B gzip (9 domains / 45 routes incl. iKuai suite, Global Proxy & App Store)

const FIRST_SCREEN_REL_PATHS = new Set([
  'index.html',
  'styles/app.css',
  'main.js',
  'lib/dom.js',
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
    .replace(/\(\s+/g, '(')
    .replace(/\s+\)/g, ')')
    .replace(/([:,\s])0px\b/g, '$10')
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

// Spec-safe ES2022 JS comment/whitespace minifier (zero external dependencies).
// Preserves strings, nested template literals, regex literals, and ASI newlines.
function minifyJs(src) {
  const isIdent = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_' || c === '$' || c.charCodeAt(0) > 127;
  const REGEX_PREV_KEYWORDS = new Set([
    'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete',
    'new', 'else', 'do', 'yield', 'await', 'export', 'default', 'extends',
  ]);
  const NO_NL_AFTER = new Set(['{', '(', '[', ',', ';', '?', ':', '=', '&', '|', '!', '~', '*', '%', '^']);
  const NO_NL_BEFORE = new Set([')', ']', '}', ',', ';', '.', ':', '?']);
  const n = src.length;
  let i = 0;
  let out = '';
  let lastChar = '';
  let lastWord = '';
  let lastKind = 'punct'; // 'ident' | 'num' | 'str' | 'punct' | 'close' | 'incdec'
  let pendingSpace = false;
  let pendingNewline = false;
  const tplBraceStack = []; // brace depth inside active ${...} template expressions

  const canStartRegex = () => {
    if (lastKind === 'ident') return REGEX_PREV_KEYWORDS.has(lastWord);
    if (lastKind === 'num' || lastKind === 'str' || lastKind === 'close' || lastKind === 'incdec') return false;
    return true;
  };

  const needsSpaceBetween = (prev, next) => {
    if (!prev || !next) return false;
    if (isIdent(prev) && isIdent(next)) return true;
    if (isIdent(prev) && next === '/') return true;
    if (prev >= '0' && prev <= '9' && next === '.') return true;
    if ((prev === '+' && next === '+') || (prev === '-' && next === '-')) return true;
    if (prev === '/' && (next === '/' || next === '*')) return true;
    return false;
  };

  const flushSep = (nextChar) => {
    if (!out) {
      pendingSpace = false;
      pendingNewline = false;
      return;
    }
    if (pendingNewline) {
      if (!NO_NL_AFTER.has(lastChar) && !NO_NL_BEFORE.has(nextChar)) {
        out += '\n';
        lastChar = '\n';
      } else if (needsSpaceBetween(lastChar, nextChar)) {
        out += ' ';
        lastChar = ' ';
      }
    } else if (pendingSpace && needsSpaceBetween(lastChar, nextChar)) {
      out += ' ';
      lastChar = ' ';
    }
    pendingSpace = false;
    pendingNewline = false;
  };

  const emitRaw = (s, kind, word = '') => {
    if (!s) return;
    flushSep(s[0]);
    out += s;
    lastChar = s[s.length - 1];
    lastKind = kind;
    lastWord = word;
  };

  const scanTemplateChunk = () => {
    // Assumes opening ` or closing } of ${...} already emitted at current i
    let chunk = '';
    while (i < n) {
      const c = src[i];
      if (c === '\\' && i + 1 < n) {
        chunk += c + src[i + 1];
        i += 2;
        continue;
      }
      if (c === '`') {
        chunk += '`';
        i += 1;
        out += chunk;
        lastChar = '`';
        lastKind = 'str';
        lastWord = '';
        return;
      }
      if (c === '$' && src[i + 1] === '{') {
        chunk += '${';
        i += 2;
        out += chunk;
        lastChar = '{';
        lastKind = 'punct';
        lastWord = '';
        tplBraceStack.push(0);
        return;
      }
      chunk += c;
      i += 1;
    }
    out += chunk;
  };

  while (i < n) {
    const c = src[i];
    const next = src[i + 1] || '';

    // Whitespace
    if (c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v') {
      pendingSpace = true;
      i += 1;
      continue;
    }
    if (c === '\n') {
      pendingNewline = true;
      i += 1;
      continue;
    }

    // Line comment
    if (c === '/' && next === '/') {
      i += 2;
      while (i < n && src[i] !== '\n') i += 1;
      continue;
    }

    // Block comment
    if (c === '/' && next === '*') {
      i += 2;
      let sawNl = false;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        if (src[i] === '\n') sawNl = true;
        i += 1;
      }
      i += 2;
      if (sawNl) pendingNewline = true;
      else pendingSpace = true;
      continue;
    }

    // String literals
    if (c === "'" || c === '"') {
      const q = c;
      let s = q;
      i += 1;
      while (i < n) {
        const ch = src[i];
        s += ch;
        i += 1;
        if (ch === '\\' && i < n) {
          s += src[i];
          i += 1;
        } else if (ch === q) {
          break;
        }
      }
      emitRaw(s, 'str');
      continue;
    }

    // Template literal start
    if (c === '`') {
      emitRaw('`', 'str');
      i += 1;
      scanTemplateChunk();
      continue;
    }

    // Regex literal
    if (c === '/' && canStartRegex()) {
      let s = '/';
      i += 1;
      let inClass = false;
      while (i < n) {
        const ch = src[i];
        s += ch;
        i += 1;
        if (ch === '\\' && i < n) {
          s += src[i];
          i += 1;
        } else if (ch === '[') {
          inClass = true;
        } else if (ch === ']') {
          inClass = false;
        } else if (ch === '/' && !inClass) {
          break;
        }
      }
      while (i < n && isIdent(src[i])) {
        s += src[i];
        i += 1;
      }
      emitRaw(s, 'str');
      continue;
    }

    // Numbers
    if ((c >= '0' && c <= '9') || (c === '.' && next >= '0' && next <= '9')) {
      let s = '';
      while (i < n && (isIdent(src[i]) || src[i] === '.')) {
        if ((src[i] === 'e' || src[i] === 'E') && (src[i + 1] === '+' || src[i + 1] === '-')) {
          s += src[i] + src[i + 1];
          i += 2;
          continue;
        }
        s += src[i];
        i += 1;
      }
      emitRaw(s, 'num');
      continue;
    }

    // Identifiers / keywords
    if (isIdent(c)) {
      let s = '';
      while (i < n && isIdent(src[i])) {
        s += src[i];
        i += 1;
      }
      emitRaw(s, 'ident', s);
      continue;
    }

    // Braces inside template ${...}
    if (c === '{') {
      if (tplBraceStack.length > 0) tplBraceStack[tplBraceStack.length - 1] += 1;
      emitRaw('{', 'punct');
      i += 1;
      continue;
    }
    if (c === ')' || c === ']' || c === '}') {
      if (lastChar === ',' && out.length >= 2) {
        const beforeComma = out[out.length - 2];
        if (beforeComma !== '[' && beforeComma !== ',') {
          out = out.slice(0, -1);
          lastChar = beforeComma;
        }
      }
      if (c === '}' && lastChar === ';' && out.length >= 2) {
        const beforeSemi = out[out.length - 2];
        if (beforeSemi !== ')' && beforeSemi !== ';' && beforeSemi !== ':' && beforeSemi !== '{') {
          out = out.slice(0, -1);
          lastChar = beforeSemi;
        }
      }
    }

    if (c === '}') {
      if (tplBraceStack.length > 0) {
        if (tplBraceStack[tplBraceStack.length - 1] === 0) {
          tplBraceStack.pop();
          pendingSpace = false;
          pendingNewline = false;
          out += '}';
          lastChar = '}';
          i += 1;
          scanTemplateChunk();
          continue;
        }
        tplBraceStack[tplBraceStack.length - 1] -= 1;
      }
      emitRaw('}', 'punct');
      i += 1;
      continue;
    }

    // ++ / --
    if ((c === '+' && next === '+') || (c === '-' && next === '-')) {
      emitRaw(c + next, 'incdec');
      i += 2;
      continue;
    }

    // ) and ]
    if (c === ')' || c === ']') {
      emitRaw(c, 'close');
      i += 1;
      continue;
    }

    emitRaw(c, 'punct');
    i += 1;
  }

  return out + '\n';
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

    const gzBuf = zlib.gzipSync(outBuf, { level: 9, memLevel: 9 });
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

  fs.writeFileSync(path.join(outDir, 'build-manifest.json'), JSON.stringify(manifest) + '\n');

  console.log('[ferro-web] Build complete:', outDir);
  for (const e of entries) {
    const tag = e.first_screen ? '[first]' : '[lazy ]';
    console.log(`  ${tag} ${e.path.padEnd(32)} raw=${String(e.raw_bytes).padStart(6)} B  gz=${String(e.gzip_bytes).padStart(5)} B`);
  }
  console.log(
    `[ferro-web] First-screen: ${firstGz} B (${(firstGz / 1024).toFixed(2)} KiB) / 96.00 KiB -> ${firstOk ? 'PASS' : 'FAIL'}`
  );
  console.log(
    `[ferro-web] Full-site   : ${totalGz} B (${(totalGz / 1024).toFixed(2)} KiB) / ${(FULL_SITE_BUDGET_BYTES / 1024).toFixed(2)} KiB -> ${totalOk ? 'PASS' : 'FAIL'}`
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
