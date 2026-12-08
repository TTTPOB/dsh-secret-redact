#!/usr/bin/env node
// Import pinned gitleaks rules from config/gitleaks.toml into rules/gitleaks.generated.json.

import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parse as parseToml } from 'smol-toml';

export const GITLEAKS_COMMIT = '5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c';
export const GITLEAKS_SOURCE_URL =
  `https://github.com/gitleaks/gitleaks/blob/${GITLEAKS_COMMIT}/config/gitleaks.toml`;

// Rules intentionally excluded with documented reasons.
export const EXCLUDED_RULES = new Map([
  [
    'generic-api-key',
    'Generic keyword + Shannon entropy fallback rule; replaced by statistical BPE detector (Layer 1) and curated field rules (Layer 2).',
  ],
  [
    'pkcs12-file',
    'File-path-only rule without content regex; FormatRule matches text content only.',
  ],
  [
    'kubernetes-secret-yaml',
    'Structural YAML path-scoped rule capturing key+value together and relying on match-target multi-doc allowlists; YAML secrets are covered by Layer 1 & Layer 2.',
  ],
]);

const POSIX_CLASSES = {
  alnum: 'A-Za-z0-9',
  alpha: 'A-Za-z',
  ascii: '\\x00-\\x7F',
  blank: ' \\t',
  digit: '0-9',
  lower: 'a-z',
  print: '\\x20-\\x7E',
  punct: '!"#$%&\x27()*+,\\-./:;<=>?@[\\\\\\]^_`{|}~',
  space: '\\s',
  upper: 'A-Z',
  word: 'A-Za-z0-9_',
  xdigit: '0-9A-Fa-f',
};

/**
 * Convert RE2 pattern syntax to JavaScript RegExp source + flags.
 * Returns { ok: true, pattern, flags } or { ok: false, reason }.
 */
export function convertRe2ToJs(re2Pattern, options = {}) {
  if (typeof re2Pattern !== 'string' || re2Pattern.length === 0) {
    return { ok: false, reason: 'Empty pattern' };
  }

  // Reject unsupported RE2 constructs that JS either rejects or misinterprets.
  if (hasUnsupportedRe2Construct(re2Pattern)) {
    return { ok: false, reason: 'Unsupported RE2 construct (e.g. (?U), \\p{}, possessive quantifier)' };
  }

  let pattern = re2Pattern;
  let flags = '';

  // Convert leading (?i) to /i flag unless wrapping inline in (?i:...) is requested.
  if (pattern.startsWith('(?i)')) {
    if (options.inlineOnly) {
      pattern = `(?i:${pattern.slice(4)})`;
    } else {
      pattern = pattern.slice(4);
      flags = 'i';
    }
  }

  // Rewrite RE2 constructs outside/inside character classes carefully.
  pattern = rewriteRe2Syntax(pattern);

  try {
    // Validate with Node's RegExp engine.
    new RegExp(pattern, flags);
  } catch (err) {
    return { ok: false, reason: `RegExp compile error: ${err.message}` };
  }

  return { ok: true, pattern, flags };
}

function hasUnsupportedRe2Construct(re2) {
  let inClass = false;
  for (let i = 0; i < re2.length; i++) {
    const ch = re2[i];
    if (ch === '\\') {
      const next = re2[i + 1];
      if (next === 'p' || next === 'P' || next === 'C') return true;
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if ((ch === '*' || ch === '+' || ch === '?' || ch === '}') && re2[i + 1] === '+') {
      return true;
    }
    if (ch === '(' && re2[i + 1] === '?') {
      if (re2.slice(i, i + 4) === '(?U)' || re2.slice(i, i + 4) === '(?U:' || re2.slice(i, i + 4) === '(?-s' || re2.slice(i, i + 4) === '(?-m') {
        return true;
      }
    }
  }
  return false;
}

function rewriteRe2Syntax(src) {
  // Pass 1: replace POSIX classes inside [...], \z -> $, \A -> ^, and (?P<name> -> (?: outside [...].
  let pass1 = '';
  let inClass = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '\\') {
      const next = src[i + 1];
      if (!inClass && next === 'z') {
        pass1 += '$';
        i++;
        continue;
      }
      if (!inClass && next === 'A') {
        pass1 += '^';
        i++;
        continue;
      }
      pass1 += ch + (next ?? '');
      i++;
      continue;
    }
    if (inClass) {
      if (ch === '[' && src[i + 1] === ':') {
        const end = src.indexOf(':]', i + 2);
        if (end !== -1) {
          const name = src.slice(i + 2, end);
          if (Object.hasOwn(POSIX_CLASSES, name)) {
            pass1 += POSIX_CLASSES[name];
            i = end + 1;
            continue;
          }
        }
      }
      if (ch === ']') {
        inClass = false;
      }
      pass1 += ch;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      pass1 += ch;
      continue;
    }
    if (ch === '(' && src[i + 1] === '?' && src[i + 2] === 'P' && src[i + 3] === '<') {
      const closeAngle = src.indexOf('>', i + 4);
      if (closeAngle !== -1) {
        pass1 += '(?:';
        i = closeAngle;
        continue;
      }
    }
    pass1 += ch;
  }

  // Pass 2: convert bare inline (?i) into (?i:...) scoped to the current branch (or whole group if at group start).
  let out = '';
  // atBranchStart tracks whether any atom has appeared in the current alternation branch of this group.
  const stack = [{ extraCloses: 0, branchCloses: 0, atBranchStart: true }];
  inClass = false;
  for (let i = 0; i < pass1.length; i++) {
    const ch = pass1[i];
    if (ch === '\\') {
      out += ch + (pass1[i + 1] ?? '');
      stack[stack.length - 1].atBranchStart = false;
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      out += ch;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      stack[stack.length - 1].atBranchStart = false;
      out += ch;
      continue;
    }
    if (ch === '(') {
      if (pass1.slice(i, i + 4) === '(?i)') {
        out += '(?i:';
        const cur = stack[stack.length - 1];
        if (cur.atBranchStart) {
          cur.extraCloses++;
        } else {
          cur.branchCloses++;
        }
        i += 3;
        continue;
      }
      stack[stack.length - 1].atBranchStart = false;
      let header = '(';
      let skip = 0;
      if (pass1[i + 1] === '?') {
        if (pass1[i + 2] === ':') {
          header = '(?:';
          skip = 2;
        } else {
          const colon = pass1.indexOf(':', i + 2);
          if (colon !== -1 && /^\?[ims-]+$/.test(pass1.slice(i + 1, colon))) {
            header = pass1.slice(i, colon + 1);
            skip = colon - i;
          }
        }
      }
      stack.push({ extraCloses: 0, branchCloses: 0, atBranchStart: true });
      out += header;
      i += skip;
      continue;
    }
    if (ch === '|') {
      const top = stack[stack.length - 1];
      if (top.branchCloses > 0) {
        out += ')'.repeat(top.branchCloses);
        top.branchCloses = 0;
      }
      top.atBranchStart = true;
      out += '|';
      continue;
    }
    if (ch === ')') {
      const top = stack.pop();
      if (top) {
        out += ')'.repeat(top.branchCloses + top.extraCloses);
      }
      out += ')';
      continue;
    }
    stack[stack.length - 1].atBranchStart = false;
    out += ch;
  }
  while (stack.length > 0) {
    const top = stack.pop();
    out += ')'.repeat(top.branchCloses + top.extraCloses);
  }
  return out;
}

/**
 * Find capturing groups in a JS RegExp source string.
 * Returns array of { index (1-based), start, end, parentIndex }.
 */
export function findCapturingGroups(pattern) {
  const groups = [];
  const stack = [];
  let inClass = false;
  let captureIdx = 0;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if (ch === '(') {
      const isNonCapturing = pattern[i + 1] === '?';
      if (isNonCapturing) {
        stack.push({ capturing: false, start: i });
      } else {
        captureIdx++;
        const parent = [...stack].reverse().find((s) => s.capturing);
        const entry = {
          capturing: true,
          index: captureIdx,
          start: i,
          end: -1,
          parentIndex: parent ? parent.index : null,
        };
        groups.push(entry);
        stack.push(entry);
      }
      continue;
    }
    if (ch === ')') {
      const top = stack.pop();
      if (top && top.capturing) {
        top.end = i;
      }
    }
  }
  return groups;
}

/**
 * Split top-level or nested alternation branches when a rule has multiple mutually exclusive
 * capturing groups and no explicit secretGroup. Returns array of { pattern, secretGroup }.
 */
function normalizePatternCaptures(ruleId, pattern, explicitSecretGroup) {
  // Handle accidental inner UUID segment capture groups in microsoft-teams-webhook so the full URL is masked.
  if (ruleId === 'microsoft-teams-webhook' && !explicitSecretGroup) {
    const fixed = pattern.replace(/\(\[a-z0-9\]{4\}-\)\{3\}/g, '(?:[a-z0-9]{4}-){3}');
    return [{ pattern: fixed, secretGroup: undefined }];
  }

  const groups = findCapturingGroups(pattern);
  if (explicitSecretGroup && explicitSecretGroup > 0) {
    if (explicitSecretGroup > groups.length) {
      throw new Error(`secretGroup ${explicitSecretGroup} exceeds capturing group count ${groups.length}`);
    }
    return [{ pattern, secretGroup: explicitSecretGroup }];
  }

  if (groups.length === 0) {
    return [{ pattern, secretGroup: undefined }];
  }

  // If group 1 exists and all other capturing groups are strictly nested inside group 1,
  // group 1 always holds the complete secret.
  if (groups.length === 1 || groups.every((g) => g.index === 1 || isDescendantOf(g, 1, groups))) {
    return [{ pattern, secretGroup: 1 }];
  }

  // Try splitting alternation branches so each variant has a single secret capture group.
  const variants = expandAlternationVariants(pattern);
  if (variants.length > 1) {
    const resolved = [];
    for (const v of variants) {
      const vGroups = findCapturingGroups(v);
      if (vGroups.length === 1 || (vGroups.length > 1 && vGroups.every((g) => g.index === 1 || isDescendantOf(g, 1, vGroups)))) {
        resolved.push({ pattern: v, secretGroup: 1 });
      } else {
        throw new Error(`Unable to isolate single secretGroup in variant: ${v}`);
      }
    }
    return resolved;
  }

  throw new Error(`Rule has ${groups.length} capturing groups without secretGroup and could not be split`);
}

function isDescendantOf(group, ancestorIdx, groups) {
  let cur = group.parentIndex;
  while (cur !== null) {
    if (cur === ancestorIdx) return true;
    const parent = groups.find((g) => g.index === cur);
    cur = parent ? parent.parentIndex : null;
  }
  return false;
}

// Parse pattern into AST of { type: 'seq'|'alt'|'group'|'atom', ... } to expand only alternations
// that have capturing groups in multiple branches.
function expandAlternationVariants(pattern) {
  const ast = parseRegexAst(pattern);
  const variants = expandNode(ast);
  // Deduplicate if needed, preserving order.
  return [...new Set(variants)];
}

function parseRegexAst(pattern) {
  let pos = 0;

  function parseAlt() {
    const branches = [parseSeq()];
    while (pos < pattern.length && pattern[pos] === '|') {
      pos++;
      branches.push(parseSeq());
    }
    return branches.length === 1 ? branches[0] : { type: 'alt', branches };
  }

  function parseSeq() {
    const items = [];
    while (pos < pattern.length) {
      const ch = pattern[pos];
      if (ch === ')' || ch === '|') break;
      if (ch === '(') {
        const start = pos;
        pos++;
        let prefix = '(';
        if (pattern[pos] === '?') {
          if (pattern[pos + 1] === ':') {
            prefix = '(?:';
            pos += 2;
          } else {
            const colon = pattern.indexOf(':', pos);
            if (colon !== -1 && /^\?[ims-]+$/.test(pattern.slice(pos, colon))) {
              prefix = pattern.slice(start, colon + 1);
              pos = colon + 1;
            } else {
              // Other (?...) group; read literally until matching ')'.
              pos = start;
              items.push({ type: 'atom', text: readLiteralGroup() });
              continue;
            }
          }
        }
        const inner = parseAlt();
        if (pattern[pos] === ')') pos++;
        let quant = readQuantifier();
        items.push({ type: 'group', prefix, inner, quant });
        continue;
      }
      if (ch === '[') {
        items.push({ type: 'atom', text: readCharClass() + readQuantifier() });
        continue;
      }
      if (ch === '\\') {
        const esc = pattern.slice(pos, pos + 2);
        pos += 2;
        items.push({ type: 'atom', text: esc + readQuantifier() });
        continue;
      }
      pos++;
      items.push({ type: 'atom', text: ch + readQuantifier() });
    }
    return { type: 'seq', items };
  }

  function readLiteralGroup() {
    const start = pos;
    let depth = 0;
    let inCls = false;
    while (pos < pattern.length) {
      const c = pattern[pos];
      if (c === '\\') {
        pos += 2;
        continue;
      }
      if (inCls) {
        if (c === ']') inCls = false;
        pos++;
        continue;
      }
      if (c === '[') {
        inCls = true;
        pos++;
        continue;
      }
      if (c === '(') depth++;
      else if (c === ')') {
        depth--;
        if (depth === 0) {
          pos++;
          break;
        }
      }
      pos++;
    }
    return pattern.slice(start, pos) + readQuantifier();
  }

  function readCharClass() {
    const start = pos;
    pos++; // '['
    while (pos < pattern.length) {
      const c = pattern[pos];
      if (c === '\\') {
        pos += 2;
        continue;
      }
      if (c === ']') {
        pos++;
        break;
      }
      pos++;
    }
    return pattern.slice(start, pos);
  }

  function readQuantifier() {
    if (pos >= pattern.length) return '';
    const ch = pattern[pos];
    let q = '';
    if (ch === '*' || ch === '+' || ch === '?') {
      q = ch;
      pos++;
    } else if (ch === '{') {
      const m = pattern.slice(pos).match(/^\{\d+(?:,\d*)?\}/);
      if (m) {
        q = m[0];
        pos += q.length;
      }
    }
    if (q && pattern[pos] === '?') {
      q += '?';
      pos++;
    }
    return q;
  }

  return parseAlt();
}

function nodeHasCapture(node) {
  if (node.type === 'atom') return false;
  if (node.type === 'seq') return node.items.some(nodeHasCapture);
  if (node.type === 'alt') return node.branches.some(nodeHasCapture);
  if (node.type === 'group') {
    return node.prefix === '(' || nodeHasCapture(node.inner);
  }
  return false;
}

function serializeNode(node) {
  if (node.type === 'atom') return node.text;
  if (node.type === 'seq') return node.items.map(serializeNode).join('');
  if (node.type === 'alt') return node.branches.map(serializeNode).join('|');
  if (node.type === 'group') return `${node.prefix}${serializeNode(node.inner)})${node.quant}`;
  return '';
}

function expandNode(node) {
  if (node.type === 'atom') return [node.text];
  if (node.type === 'seq') {
    let acc = [''];
    for (const item of node.items) {
      const parts = expandNode(item);
      const next = [];
      for (const a of acc) {
        for (const p of parts) {
          next.push(a + p);
        }
      }
      acc = next;
    }
    return acc;
  }
  if (node.type === 'alt') {
    const branchesWithCapture = node.branches.filter(nodeHasCapture).length;
    if (branchesWithCapture <= 1) {
      return [serializeNode(node)];
    }
    const out = [];
    for (const b of node.branches) {
      out.push(...expandNode(b));
    }
    return out;
  }
  if (node.type === 'group') {
    if (node.quant) {
      // Do not split across a quantified group.
      return [serializeNode(node)];
    }
    const innerVariants = expandNode(node.inner);
    return innerVariants.map((iv) => `${node.prefix}${iv})`);
  }
  return [''];
}

/**
 * Convert gitleaks allowlist entries (`regexes` and `stopwords`) into FormatRule allowlists.
 * Note: path-based (`paths`) and commit-based (`commits`) allowlists do not apply to tool output
 * redaction (which scans arbitrary tool output text rather than repository files/commits) and are
 * intentionally not imported. An `AND` allowlist that depends on `paths`/`commits` is also skipped
 * so its regexes/stopwords are not over-applied unconditionally.
 */
function convertAllowlists(ruleId, rawAllowlists) {
  if (!Array.isArray(rawAllowlists) || rawAllowlists.length === 0) {
    return { ok: true, allowlist: undefined };
  }
  const regexes = [];
  const stopwords = [];
  for (const al of rawAllowlists) {
    if (!al || typeof al !== 'object') continue;
    const isAnd = typeof al.condition === 'string' && al.condition.toUpperCase() === 'AND';
    const hasPathOrCommit =
      (Array.isArray(al.paths) && al.paths.length > 0) ||
      (Array.isArray(al.commits) && al.commits.length > 0);
    if (isAnd && hasPathOrCommit) {
      continue;
    }
    if (Array.isArray(al.regexes)) {
      for (const rawRe of al.regexes) {
        const conv = convertRe2ToJs(rawRe, { inlineOnly: true });
        if (!conv.ok) {
          return { ok: false, reason: `Allowlist regex error in ${ruleId}: ${conv.reason}` };
        }
        regexes.push(conv.pattern);
      }
    }
    if (Array.isArray(al.stopwords)) {
      for (const sw of al.stopwords) {
        stopwords.push(String(sw));
      }
    }
  }
  const uniqueRegexes = [...new Set(regexes)];
  const uniqueStopwords = [...new Set(stopwords)];
  if (uniqueRegexes.length === 0 && uniqueStopwords.length === 0) {
    return { ok: true, allowlist: undefined };
  }
  const allowlist = {};
  if (uniqueRegexes.length > 0) allowlist.regexes = uniqueRegexes;
  if (uniqueStopwords.length > 0) allowlist.stopwords = uniqueStopwords;
  return { ok: true, allowlist };
}

function mergeAllowlists(ruleAllowlist, globalAllowlist) {
  if (!ruleAllowlist && !globalAllowlist) return undefined;
  const regexes = [
    ...new Set([
      ...(ruleAllowlist?.regexes ?? []),
      ...(globalAllowlist?.regexes ?? []),
    ]),
  ];
  const stopwords = [
    ...new Set([
      ...(ruleAllowlist?.stopwords ?? []),
      ...(globalAllowlist?.stopwords ?? []),
    ]),
  ];
  if (regexes.length === 0 && stopwords.length === 0) return undefined;
  const merged = {};
  if (regexes.length > 0) merged.regexes = regexes;
  if (stopwords.length > 0) merged.stopwords = stopwords;
  return merged;
}

/**
 * Parse gitleaks.toml text and convert eligible rules into FormatRule[].
 */
export function importGitleaksToml(tomlText, sourceUrl = GITLEAKS_SOURCE_URL) {
  const parsed = parseToml(tomlText);
  const rawRules = parsed.rules ?? [];

  // Root-level allowlist ([allowlist] and/or [[allowlists]]): import regexes and stopwords
  // as a global allowlist merged into each imported rule; paths/commits do not apply to tool output.
  const rawGlobalAllowlists = [
    ...(parsed.allowlist ? [parsed.allowlist] : []),
    ...(Array.isArray(parsed.allowlists) ? parsed.allowlists : []),
  ];
  const globalAllowConv = convertAllowlists('global-allowlist', rawGlobalAllowlists);
  if (!globalAllowConv.ok) {
    throw new Error(globalAllowConv.reason);
  }
  const globalAllowlist = globalAllowConv.allowlist;

  const rules = [];
  const excluded = [];
  const failed = [];
  const splitRules = [];

  for (const raw of rawRules) {
    const id = raw.id;
    if (EXCLUDED_RULES.has(id)) {
      excluded.push({ id, reason: EXCLUDED_RULES.get(id) });
      continue;
    }
    if (!raw.regex) {
      excluded.push({ id, reason: 'Rule has no regex field (file-path-only rule).' });
      continue;
    }

    const conv = convertRe2ToJs(raw.regex);
    if (!conv.ok) {
      failed.push({ id, reason: conv.reason });
      continue;
    }

    const rawRuleAllowlists = [
      ...(raw.allowlist ? [raw.allowlist] : []),
      ...(Array.isArray(raw.allowlists) ? raw.allowlists : []),
    ];
    const allowConv = convertAllowlists(id, rawRuleAllowlists);
    if (!allowConv.ok) {
      failed.push({ id, reason: allowConv.reason });
      continue;
    }
    const mergedAllowlist = mergeAllowlists(allowConv.allowlist, globalAllowlist);

    let variants;
    try {
      variants = normalizePatternCaptures(id, conv.pattern, raw.secretGroup);
      for (const v of variants) {
        new RegExp(v.pattern, conv.flags);
      }
    } catch (err) {
      failed.push({ id, reason: err.message });
      continue;
    }

    if (variants.length > 1) {
      splitRules.push({ id, count: variants.length });
    }

    const keywords = Array.isArray(raw.keywords) && raw.keywords.length > 0
      ? raw.keywords.map((k) => String(k).toLowerCase())
      : undefined;

    const entropy =
      typeof raw.entropy === 'number' && Number.isFinite(raw.entropy) && raw.entropy > 0
        ? raw.entropy
        : undefined;

    variants.forEach((variant, idx) => {
      const ruleId = variants.length === 1 ? id : `${id}-${idx + 1}`;
      const out = {
        id: ruleId,
        pattern: variant.pattern,
      };
      if (conv.flags) out.flags = conv.flags;
      if (variant.secretGroup !== undefined && variant.secretGroup > 0) {
        out.secretGroup = variant.secretGroup;
      }
      if (entropy !== undefined) out.entropy = entropy;
      if (keywords) out.keywords = keywords;
      out.source = sourceUrl;
      if (mergedAllowlist) out.allowlist = mergedAllowlist;
      rules.push(out);
    });
  }

  return {
    totalSourceRules: rawRules.length,
    rules,
    globalAllowlist,
    excluded,
    failed,
    splitRules,
  };
}

export function fetchPinnedGitleaksToml(commit = GITLEAKS_COMMIT) {
  return execFileSync(
    'gh',
    [
      'api',
      `repos/gitleaks/gitleaks/contents/config/gitleaks.toml?ref=${commit}`,
      '-H',
      'Accept: application/vnd.github.raw+json',
    ],
    { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 },
  );
}

function main() {
  const args = process.argv.slice(2);
  let inputPath = null;
  let outputPath = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'rules', 'gitleaks.generated.json');

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--input' && args[i + 1]) {
      inputPath = resolve(args[++i]);
    } else if (args[i] === '--output' && args[i + 1]) {
      outputPath = resolve(args[++i]);
    }
  }

  const tomlText = inputPath ? readFileSync(inputPath, 'utf8') : fetchPinnedGitleaksToml(GITLEAKS_COMMIT);
  const report = importGitleaksToml(tomlText, GITLEAKS_SOURCE_URL);

  mkdirSync(dirname(outputPath), { recursive: true });
  writeFileSync(outputPath, JSON.stringify(report.rules, null, 2) + '\n', 'utf8');

  console.log(`Gitleaks commit: ${GITLEAKS_COMMIT}`);
  console.log(`Source rules: ${report.totalSourceRules}`);
  console.log(`Imported FormatRule entries: ${report.rules.length}`);
  if (report.splitRules.length > 0) {
    console.log(`Split multi-branch capture rules: ${report.splitRules.map((s) => `${s.id} (${s.count})`).join(', ')}`);
  }
  console.log(`Excluded rules (${report.excluded.length}):`);
  for (const ex of report.excluded) {
    console.log(`  - ${ex.id}: ${ex.reason}`);
  }
  console.log(`Failed conversions (${report.failed.length}):`);
  for (const f of report.failed) {
    console.log(`  - ${f.id}: ${f.reason}`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}
