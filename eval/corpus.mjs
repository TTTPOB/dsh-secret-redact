// Public-corpus false-positive benchmark: run the engine over real, credential-free text and
// report how much of it would be rewritten. Values are never printed; hit records only carry
// offsets, lengths, layers and rule ids.
//
//   node eval/corpus.mjs --corpus eval/generated/corpus.txt --label after
//   node eval/corpus.mjs --corpus eval/generated/corpus.txt --label after --real-vault
//   node eval/corpus.mjs --harness ../deepseek-harness --skills ~/.agents/skills --label before
//
// Output: eval/generated/corpus-<label>.json (aggregates) and, with --hits, a JSONL file with
// one record per hit. Only aggregates and rule ids go to stdout.
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMemoryVault, createRedactor, loadFormatRules, loadRuleFile } from '../dist/engine/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function flag(name, fallback = undefined) {
  const i = process.argv.indexOf('--' + name);
  return i === -1 ? fallback : process.argv[i + 1];
}
const has = (name) => process.argv.includes('--' + name);

function walk(dir, accept, out = []) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.name === 'node_modules' || e.name === '.git' || e.name === 'dist') continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p, accept, out);
    else if (accept(p)) out.push(p);
  }
  return out;
}

const corpus = [];
const corpusList = flag('corpus');
if (corpusList) {
  corpus.push(...readFileSync(resolve(corpusList), 'utf8').split('\n').filter(Boolean));
} else {
  const harness = flag('harness');
  if (!harness) {
    console.error('pass --corpus <file list> or --harness <deepseek-harness checkout>');
    process.exit(2);
  }
  const harnessDir = resolve(harness);
  corpus.push(...walk(harnessDir, (p) => p.endsWith('.md') && p.includes('/docs/')));
  corpus.push(...walk(harnessDir, (p) => p.endsWith('.ts') && p.includes('/src/') && p.includes('/packages/')));
  corpus.push(...walk(join(harnessDir, 'snapshots'), (p) => p.endsWith('.jsonl')));
  const skills = flag('skills');
  if (skills) corpus.push(...walk(resolve(skills), (p) => p.endsWith('.md')));
  corpus.push(...walk(join(ROOT, 'src'), () => true));
  corpus.push(...walk(join(ROOT, 'docs'), (p) => p.endsWith('.md')));
}
corpus.sort();

const label = flag('label', 'run');
const outDir = resolve(flag('out', join(ROOT, 'eval', 'generated')));

// Neutral classes: hashes and UUIDs are don't-care in this benchmark, same as in eval/run.mjs.
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX_RE = /^[0-9a-f]{7,64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const realValues = [];
if (has('real-vault')) {
  const vaultFile = resolve(flag('vault', join(homedir(), '.dsh', 'plugins', 'dsh-secret-redact', 'vault', 'vault.jsonl')));
  for (const line of readFileSync(vaultFile, 'utf8').split('\n')) {
    if (!line) continue;
    realValues.push(JSON.parse(line).value);
  }
}
const realValueSet = new Set(realValues);

// Deterministic synthetic key: handles stay stable across resets.
const KEY = Buffer.from('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex');
class RollingVault {
  constructor() {
    this.inner = createMemoryVault(KEY);
  }
  reset() {
    this.inner = createMemoryVault(KEY);
  }
  get(id) {
    return this.inner.get(id);
  }
  put(value) {
    return this.inner.put(value);
  }
  values() {
    return realValues.length ? [...realValues, ...this.inner.values()] : this.inner.values();
  }
}

const rules = loadRuleFile(join(ROOT, 'rules', 'redaction-rules.yaml'));
const formats = loadFormatRules(join(ROOT, 'rules', 'gitleaks.generated.json'));
const vault = new RollingVault();
const redactor = createRedactor({ rules, formats, vault });

const perRule = new Map();
const perShape = new Map();
const hitRecords = [];
let totalChars = 0;
let maskedChars = 0;
let totalHits = 0;
let neutralChars = 0;
let neutralHits = 0;
let realVaultHits = 0;
let knownHitsAll = 0;
let filesWithHits = 0;

for (const path of corpus) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    continue;
  }
  totalChars += text.length;
  // One redaction per file: propagation across unrelated files is not what this measures.
  vault.reset();
  const res = redactor.redact(text, { sessionId: path });
  if (res.hits.length) filesWithHits++;
  for (const h of res.hits) {
    const len = h.end - h.start;
    const value = text.slice(h.start, h.end);
    maskedChars += len;
    totalHits++;
    const ruleKey = `${h.layer}:${h.ruleId}`;
    const rule = perRule.get(ruleKey) ?? { hits: 0, chars: 0 };
    rule.hits++;
    rule.chars += len;
    perRule.set(ruleKey, rule);
    const shape = UUID_RE.test(value) ? 'uuid' : HEX64_RE.test(value) ? 'hex64' : HEX_RE.test(value) ? 'hex' : /^[0-9]+$/.test(value) ? 'digits' : 'other';
    const shapeEntry = perShape.get(shape) ?? { hits: 0, chars: 0 };
    shapeEntry.hits++;
    shapeEntry.chars += len;
    perShape.set(shape, shapeEntry);
    if (shape === 'uuid' || shape === 'hex64') {
      neutralHits++;
      neutralChars += len;
    }
    if (h.ruleId === 'known:vault') {
      knownHitsAll++;
      if (realValueSet.has(value)) realVaultHits++;
    }
    if (flag('hits')) {
      hitRecords.push({ path, s: h.start, e: h.end, len, layer: h.layer, rule: h.ruleId, shape });
    }
  }
}

const summary = {
  label,
  realVault: has('real-vault'),
  files: corpus.length,
  totalChars,
  maskedChars,
  maskedRatio: maskedChars / totalChars,
  hitsPer100k: (totalHits / totalChars) * 100000,
  filesWithHits,
  knownHitsAll,
  realVaultHits,
  neutralHits,
  neutralChars,
  nonNeutralHits: totalHits - neutralHits,
  nonNeutralChars: maskedChars - neutralChars,
  nonNeutralPer100k: ((totalHits - neutralHits) / totalChars) * 100000,
  perRule: [...perRule.entries()]
    .sort((a, b) => b[1].chars - a[1].chars)
    .map(([id, v]) => ({ id, ...v })),
  perShape: [...perShape.entries()].sort((a, b) => b[1].chars - a[1].chars).map(([id, v]) => ({ id, ...v })),
};
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, `corpus-${label}.json`), JSON.stringify(summary, null, 1));
if (flag('hits')) {
  writeFileSync(resolve(flag('hits')), hitRecords.map((r) => JSON.stringify(r)).join('\n') + '\n');
}
console.log(
  `TOTAL[${label}${has('real-vault') ? ' realvault' : ''}] files=${summary.files} chars=${totalChars} ` +
    `masked=${maskedChars} ratio=${(summary.maskedRatio * 100).toFixed(3)}% hits/100k=${summary.hitsPer100k.toFixed(2)} ` +
    `filesWithHits=${filesWithHits} known=${knownHitsAll} knownFromRealVault=${realVaultHits}`,
);
console.log(
  `NEUTRAL(uuid+hex64) hits=${neutralHits} chars=${neutralChars} | NON-NEUTRAL hits=${summary.nonNeutralHits} ` +
    `chars=${summary.nonNeutralChars} per100k=${summary.nonNeutralPer100k.toFixed(2)}`,
);
for (const r of summary.perRule.slice(0, 8)) console.log(`rule ${r.id} hits=${r.hits} chars=${r.chars}`);
