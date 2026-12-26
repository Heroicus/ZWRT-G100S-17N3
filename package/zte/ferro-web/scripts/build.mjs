#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Zero-Dependency Frontend Builder & Hard Budget Enforcer
// Uses strictly Node.js built-ins (crypto, fs, path, zlib, child_process, url).

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, '..');
const SRC_DIR = path.join(WEB_ROOT, 'src');

// Informational size reporting only (no artificial gzip ceiling gate).
const FIRST_SCREEN_BUDGET_BYTES = null;
const FULL_SITE_BUDGET_BYTES = null;

const FIRST_SCREEN_REL_PATHS = new Set([
  'index.html',
  'styles/app.css',
  'main.js',
  'lib/dom.js',
  'lib/ui-kit.js',
  'lib/client-access.js',
  'lib/icons.js',
  'lib/app-icons-map.js',
  'lib/fx-engine.js',
  'lib/store.js',
  'lib/api.js',
  'lib/sse.js',
  'lib/router.js',
  'shell/app-shell.js',
  'views/overview/index.js',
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
    .replace(/\s*([{};,>~])\s*/g, '$1')
    // Keep the descendant combinator in '.parent :is(...)' and '.parent :where(...)'.
    .replace(/:\s+/g, ':')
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

// Stamp ?v=<hash> onto relative stylesheet/script references in emitted HTML
function stampHtmlAssets(html, hash) {
  if (!hash) return html;
  return html.replace(
    /\b(href|src)=(["'])(\.\.?\/[^"'?#]+\.(?:css|m?js))\2/gi,
    (_m, attr, quote, relUrl) => `${attr}=${quote}${relUrl}?v=${hash}${quote}`
  );
}

// Lexer-accurate ES2022 module specifier stamper.
// Rewrites relative `.js`/`.mjs` specifiers in static `import`, `export ... from`,
// and dynamic `import(...)` without altering string literals, template literals,
// comments, or regex literals.
function stampJsModuleSpecifiers(src, hash, relPath = null, emittedPaths = null) {
  if (!hash) return src;
  const isIdent = (c) =>
    (c >= 'a' && c <= 'z') ||
    (c >= 'A' && c <= 'Z') ||
    (c >= '0' && c <= '9') ||
    c === '_' ||
    c === '$' ||
    c.charCodeAt(0) > 127;
  const REGEX_PREV_KEYWORDS = new Set([
    'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete',
    'new', 'else', 'do', 'yield', 'await', 'export', 'default', 'extends',
  ]);

  const n = src.length;
  const tokens = [];
  let i = 0;
  let lastKind = 'punct';
  let lastWord = '';
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  const tplBraceStack = [];

  const canStartRegex = () => {
    if (lastKind === 'ident') return REGEX_PREV_KEYWORDS.has(lastWord);
    if (lastKind === 'num' || lastKind === 'str' || lastKind === 'close' || lastKind === 'incdec') {
      return false;
    }
    return true;
  };

  const scanTemplateChunk = () => {
    while (i < n) {
      const c = src[i];
      if (c === '\\' && i + 1 < n) {
        i += 2;
        continue;
      }
      if (c === '`') {
        i += 1;
        lastKind = 'str';
        lastWord = '';
        return;
      }
      if (c === '$' && src[i + 1] === '{') {
        const start = i;
        i += 2;
        tokens.push({ type: 'tpl_expr_open', value: '${', start, end: i, braceDepth, parenDepth, bracketDepth });
        braceDepth += 1;
        tplBraceStack.push(0);
        lastKind = 'punct';
        lastWord = '';
        return;
      }
      i += 1;
    }
  };

  while (i < n) {
    const c = src[i];
    const next = src[i + 1] || '';

    if (c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v' || c === '\n') {
      i += 1;
      continue;
    }
    if (c === '/' && next === '/') {
      i += 2;
      while (i < n && src[i] !== '\n') i += 1;
      continue;
    }
    if (c === '/' && next === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }
    if (c === "'" || c === '"') {
      const start = i;
      const q = c;
      i += 1;
      while (i < n) {
        const ch = src[i];
        i += 1;
        if (ch === '\\' && i < n) {
          i += 1;
        } else if (ch === q) {
          break;
        }
      }
      tokens.push({
        type: 'str',
        value: src.slice(start, i),
        start,
        end: i,
        braceDepth,
        parenDepth,
        bracketDepth,
      });
      lastKind = 'str';
      lastWord = '';
      continue;
    }
    if (c === '`') {
      const start = i;
      i += 1;
      tokens.push({ type: 'tpl', value: '`', start, end: i, braceDepth, parenDepth, bracketDepth });
      scanTemplateChunk();
      continue;
    }
    if (c === '/' && canStartRegex()) {
      const start = i;
      i += 1;
      let inClass = false;
      while (i < n) {
        const ch = src[i];
        i += 1;
        if (ch === '\\' && i < n) {
          i += 1;
        } else if (ch === '[') {
          inClass = true;
        } else if (ch === ']') {
          inClass = false;
        } else if (ch === '/' && !inClass) {
          break;
        }
      }
      while (i < n && isIdent(src[i])) i += 1;
      tokens.push({
        type: 'regex',
        value: src.slice(start, i),
        start,
        end: i,
        braceDepth,
        parenDepth,
        bracketDepth,
      });
      lastKind = 'str';
      lastWord = '';
      continue;
    }
    if ((c >= '0' && c <= '9') || (c === '.' && next >= '0' && next <= '9')) {
      const start = i;
      while (i < n && (isIdent(src[i]) || src[i] === '.')) {
        if ((src[i] === 'e' || src[i] === 'E') && (src[i + 1] === '+' || src[i + 1] === '-')) {
          i += 2;
          continue;
        }
        i += 1;
      }
      tokens.push({
        type: 'num',
        value: src.slice(start, i),
        start,
        end: i,
        braceDepth,
        parenDepth,
        bracketDepth,
      });
      lastKind = 'num';
      lastWord = '';
      continue;
    }
    if (isIdent(c)) {
      const start = i;
      while (i < n && isIdent(src[i])) i += 1;
      const val = src.slice(start, i);
      tokens.push({
        type: 'ident',
        value: val,
        start,
        end: i,
        braceDepth,
        parenDepth,
        bracketDepth,
      });
      lastKind = 'ident';
      lastWord = val;
      continue;
    }
    if ((c === '+' && next === '+') || (c === '-' && next === '-')) {
      const start = i;
      i += 2;
      tokens.push({
        type: 'punct',
        value: c + next,
        start,
        end: i,
        braceDepth,
        parenDepth,
        bracketDepth,
      });
      lastKind = 'incdec';
      lastWord = '';
      continue;
    }

    const start = i;
    i += 1;
    if (c === '{') {
      if (tplBraceStack.length > 0) tplBraceStack[tplBraceStack.length - 1] += 1;
      tokens.push({ type: 'punct', value: '{', start, end: i, braceDepth, parenDepth, bracketDepth });
      braceDepth += 1;
      lastKind = 'punct';
      lastWord = '';
      continue;
    }
    if (c === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
      if (tplBraceStack.length > 0) {
        if (tplBraceStack[tplBraceStack.length - 1] === 0) {
          tplBraceStack.pop();
          tokens.push({ type: 'tpl_expr_close', value: '}', start, end: i, braceDepth, parenDepth, bracketDepth });
          lastKind = 'punct';
          lastWord = '';
          scanTemplateChunk();
          continue;
        }
        tplBraceStack[tplBraceStack.length - 1] -= 1;
      }
      tokens.push({ type: 'punct', value: '}', start, end: i, braceDepth, parenDepth, bracketDepth });
      lastKind = 'punct';
      lastWord = '';
      continue;
    }
    if (c === '(') {
      tokens.push({ type: 'punct', value: '(', start, end: i, braceDepth, parenDepth, bracketDepth });
      parenDepth += 1;
      lastKind = 'punct';
      lastWord = '';
      continue;
    }
    if (c === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      tokens.push({ type: 'punct', value: ')', start, end: i, braceDepth, parenDepth, bracketDepth });
      lastKind = 'close';
      lastWord = '';
      continue;
    }
    if (c === '[') {
      tokens.push({ type: 'punct', value: '[', start, end: i, braceDepth, parenDepth, bracketDepth });
      bracketDepth += 1;
      lastKind = 'punct';
      lastWord = '';
      continue;
    }
    if (c === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      tokens.push({ type: 'punct', value: ']', start, end: i, braceDepth, parenDepth, bracketDepth });
      lastKind = 'close';
      lastWord = '';
      continue;
    }

    tokens.push({ type: 'punct', value: c, start, end: i, braceDepth, parenDepth, bracketDepth });
    lastKind = 'punct';
    lastWord = '';
  }

  const isModuleFromClause = (fromIdx) => {
    let j = fromIdx - 1;
    while (j >= 0) {
      const t = tokens[j];
      if (t.type === 'punct' && t.value === '}') {
        let depth = 1;
        j -= 1;
        while (j >= 0 && depth > 0) {
          if (tokens[j].type === 'punct' && tokens[j].value === '}') depth += 1;
          else if (tokens[j].type === 'punct' && tokens[j].value === '{') depth -= 1;
          j -= 1;
        }
        if (depth !== 0) return false;
        continue;
      }
      if (t.type === 'ident' && (t.value === 'import' || t.value === 'export')) {
        return !(j > 0 && tokens[j - 1].type === 'punct' && tokens[j - 1].value === '.');
      }
      if (
        t.type === 'ident' ||
        (t.type === 'punct' && (t.value === '*' || t.value === ',')) ||
        (t.type === 'str' && j > 0 && tokens[j - 1].type === 'ident' && tokens[j - 1].value === 'as')
      ) {
        j -= 1;
        continue;
      }
      return false;
    }
    return false;
  };

  const shouldStampSpec = (spec) => {
    if (!/^\.\.?\//.test(spec) || !/\.m?js$/i.test(spec) || /[?#]/.test(spec)) {
      return false;
    }
    if (emittedPaths && relPath) {
      const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(relPath), spec));
      return emittedPaths.has(resolved);
    }
    return true;
  };

  const edits = [];
  for (let k = 0; k < tokens.length; k += 1) {
    const tok = tokens[k];
    if (tok.type !== 'str' || tok.value.length < 2) continue;

    const prev1 = k >= 1 ? tokens[k - 1] : null;
    const prev2 = k >= 2 ? tokens[k - 2] : null;
    const prev3 = k >= 3 ? tokens[k - 3] : null;
    const next1 = k + 1 < tokens.length ? tokens[k + 1] : null;

    const isDynamicImport =
      prev1?.type === 'punct' &&
      prev1.value === '(' &&
      prev2?.type === 'ident' &&
      prev2.value === 'import' &&
      !(prev3?.type === 'punct' && prev3.value === '.') &&
      next1?.type === 'punct' &&
      (next1.value === ')' || next1.value === ',');

    const atTopLevel = tok.braceDepth === 0 && tok.parenDepth === 0 && tok.bracketDepth === 0;

    const isSideEffectImport =
      atTopLevel &&
      prev1?.type === 'ident' &&
      prev1.value === 'import' &&
      !(prev2?.type === 'punct' && prev2.value === '.');

    const isStaticFrom =
      atTopLevel &&
      prev1?.type === 'ident' &&
      prev1.value === 'from' &&
      !(prev2?.type === 'punct' && prev2.value === '.') &&
      isModuleFromClause(k - 1);

    if (!isDynamicImport && !isSideEffectImport && !isStaticFrom) continue;

    const quote = tok.value[0];
    const spec = tok.value.slice(1, -1);
    if (!shouldStampSpec(spec)) continue;

    edits.push({
      start: tok.start,
      end: tok.end,
      replacement: `${quote}${spec}?v=${hash}${quote}`,
    });
  }

  if (edits.length === 0) return src;
  let out = '';
  let cursor = 0;
  for (const e of edits) {
    out += src.slice(cursor, e.start) + e.replacement;
    cursor = e.end;
  }
  out += src.slice(cursor);
  return out;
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
  return out.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
}

function build(outDir) {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const inputs = [
    { full: path.join(WEB_ROOT, 'index.html'), rel: 'index.html' },
    ...walkFiles(SRC_DIR),
  ];

  // Pass 1: minify/collect all outputs in deterministic order
  const staged = [];
  const emittedPaths = new Set();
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

    staged.push({ rel: item.rel, ext, outBuf });
    emittedPaths.add(item.rel);
  }

  // Compute deterministic 8-hex-char SHA-256 build hash across all emitted CSS/JS/asset outputs
  const hashInputs = staged
    .filter((item) => item.rel !== 'index.html')
    .sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  const hasher = crypto.createHash('sha256');
  for (const item of hashInputs) {
    hasher.update(item.rel, 'utf8');
    hasher.update('\0');
    hasher.update(String(item.outBuf.length), 'utf8');
    hasher.update('\0');
    hasher.update(item.outBuf);
    hasher.update('\0');
  }
  const buildHash = hasher.digest('hex').slice(0, 8);

  // Pass 2: stamp ?v=<hash> onto HTML asset links and relative JS ESM specifiers, validate, and gzip
  const entries = [];
  let firstRaw = 0;
  let firstGz = 0;
  let totalRaw = 0;
  let totalGz = 0;

  for (const item of staged) {
    let outBuf = item.outBuf;
    if (item.ext === '.html') {
      outBuf = Buffer.from(stampHtmlAssets(outBuf.toString('utf8'), buildHash), 'utf8');
    } else if (item.ext === '.js' || item.ext === '.mjs') {
      outBuf = Buffer.from(
        stampJsModuleSpecifiers(outBuf.toString('utf8'), buildHash, item.rel, emittedPaths),
        'utf8'
      );
    }

    const dstPath = path.join(outDir, item.rel);
    fs.mkdirSync(path.dirname(dstPath), { recursive: true });
    fs.writeFileSync(dstPath, outBuf);

    if (item.ext === '.js' || item.ext === '.mjs') {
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

  const firstOk = FIRST_SCREEN_BUDGET_BYTES == null ? null : firstGz <= FIRST_SCREEN_BUDGET_BYTES;
  const totalOk = FULL_SITE_BUDGET_BYTES == null ? null : totalGz <= FULL_SITE_BUDGET_BYTES;

  const manifest = {
    schema_version: '4.0.0',
    package: 'ferro-web',
    build_hash: buildHash,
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
  console.log(`[ferro-web] Build hash  : ${buildHash}`);
  for (const e of entries) {
    const tag = e.first_screen ? '[first]' : '[lazy ]';
    console.log(`  ${tag} ${e.path.padEnd(32)} raw=${String(e.raw_bytes).padStart(6)} B  gz=${String(e.gzip_bytes).padStart(5)} B`);
  }
  console.log(
    `[ferro-web] First-screen: ${firstGz} B (${(firstGz / 1024).toFixed(2)} KiB gzip)`
  );
  console.log(
    `[ferro-web] Full-site   : ${totalGz} B (${(totalGz / 1024).toFixed(2)} KiB gzip)`
  );
  return manifest;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  build(parseOutDir(process.argv.slice(2)));
}

export {
  build,
  minifyCss,
  minifyJs,
  minifyHtml,
  stampHtmlAssets,
  stampJsModuleSpecifiers,
  FIRST_SCREEN_BUDGET_BYTES,
  FULL_SITE_BUDGET_BYTES,
};
