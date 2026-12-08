#!/usr/bin/env node
// Evaluation runner for dsh-secret-redact.
// Usage:
//   node eval/run.mjs [--split tune|holdout|all] [--min-length 12] [--max-cpt 2.5]

import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createMemoryVault,
  createRedactor,
  loadFormatRules,
  loadRuleFile,
} from '../dist/engine/index.js';
import { compileFormatRules, scanFormatRules } from '../dist/engine/format.js';
import { parseStructuredDocuments } from '../dist/engine/structured.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);

function getArg(name, fallback) {
  const idx = args.indexOf(name);
  return idx !== -1 && idx + 1 < args.length ? args[idx + 1] : fallback;
}

const splitFilter = getArg('--split', 'all');
const minLength = Number(getArg('--min-length', '12'));
const maxCharsPerToken = Number(getArg('--max-cpt', '2.5'));

const rules = loadRuleFile(join(ROOT, 'rules', 'redaction-rules.yaml'));
const formats = loadFormatRules(join(ROOT, 'rules', 'gitleaks.generated.json'));
const compiledFormats = compileFormatRules([...formats, ...(rules.formats ?? [])]);

const datasetPath = join(ROOT, 'eval', 'generated', 'dataset.json');
if (!existsSync(datasetPath)) {
  console.error('Missing eval/generated/dataset.json. Run `node eval/generate.mjs` first.');
  process.exit(1);
}
const dataset = JSON.parse(readFileSync(datasetPath, 'utf8'));

function makeRedactor() {
  return createRedactor({
    rules,
    formats,
    vault: createMemoryVault(Buffer.alloc(32, 42)),
    statistical: { minLength, maxCharsPerToken },
  });
}

function isCompletelyCovered(text, secret, hits, redactedText) {
  if (!secret) return false;
  if (redactedText !== undefined && redactedText.includes(secret)) {
    return false;
  }
  let searchFrom = 0;
  let foundAny = false;
  while (true) {
    const idx = text.indexOf(secret, searchFrom);
    if (idx === -1) break;
    foundAny = true;
    const end = idx + secret.length;
    if (!hits.some((h) => h.start <= idx && h.end >= end)) {
      return false;
    }
    searchFrom = idx + 1;
  }
  return foundAny;
}

function runFormatOnly(text) {
  const scopes = parseStructuredDocuments(text)?.scopes ?? [];
  return scanFormatRules(text, text.toLowerCase(), compiledFormats, scopes);
}

function evalStatisticalSplit(splitName) {
  const pos = dataset.statisticalPositives.filter((s) => s.split === splitName);
  const neg = dataset.statisticalNegatives.filter((s) => s.split === splitName);

  const posByShape = {};
  const posByBucket = {};
  const posByContext = {};
  const posByLayer = {};
  const posFailures = [];
  let posCovered = 0;
  let fmtPosCovered = 0;

  for (const s of pos) {
    const redactor = makeRedactor();
    const res = redactor.redact(s.text);
    const covered = isCompletelyCovered(s.text, s.secret, res.hits, res.text);
    const fmtHits = runFormatOnly(s.text);
    if (isCompletelyCovered(s.text, s.secret, fmtHits)) {
      fmtPosCovered++;
    }

    posByShape[s.shape] ??= { total: 0, covered: 0 };
    posByShape[s.shape].total++;
    posByBucket[s.lengthBucket] ??= { total: 0, covered: 0 };
    posByBucket[s.lengthBucket].total++;
    const ctxKey = String(s.contextIdx ?? 'default');
    posByContext[ctxKey] ??= { total: 0, covered: 0 };
    posByContext[ctxKey].total++;

    if (covered) {
      posCovered++;
      posByShape[s.shape].covered++;
      posByBucket[s.lengthBucket].covered++;
      posByContext[ctxKey].covered++;
      for (const h of res.hits) {
        posByLayer[h.layer] = (posByLayer[h.layer] ?? 0) + 1;
      }
    } else {
      posFailures.push({
        id: s.id,
        shape: s.shape,
        lengthBucket: s.lengthBucket,
        contextIdx: s.contextIdx,
        secretLen: s.secret.length,
        secret: s.secret,
        hits: res.hits.map((h) => ({
          ...h,
          matched: s.text.slice(h.start, h.end),
        })),
      });
    }
  }

  const negByCat = {};
  const negFailures = [];
  let negModified = 0;
  let fmtNegHit = 0;

  for (const s of neg) {
    const redactor = makeRedactor();
    const res = redactor.redact(s.text);
    const modified = res.text !== s.text;
    const fmtHits = runFormatOnly(s.text);
    if (fmtHits.length > 0) fmtNegHit++;

    negByCat[s.category] ??= { total: 0, modified: 0 };
    negByCat[s.category].total++;
    if (modified) {
      negModified++;
      negByCat[s.category].modified++;
      negFailures.push({
        id: s.id,
        category: s.category,
        hits: res.hits.map((h) => ({
          layer: h.layer,
          ruleId: h.ruleId,
          matched: s.text.slice(h.start, h.end),
        })),
      });
    }
  }

  console.log(`\n=== Statistical Evaluation [${splitName}] (minLength=${minLength}, maxCharsPerToken=${maxCharsPerToken}) ===`);
  console.log(
    `1. Positive complete coverage: ${posCovered}/${pos.length} (${((posCovered / Math.max(1, pos.length)) * 100).toFixed(1)}%)`,
  );
  console.log(
    `2. Negative false-modify rate: ${negModified}/${neg.length} (${((negModified / Math.max(1, neg.length)) * 100).toFixed(1)}%)`,
  );
  console.log(
    `   Format-layer standalone: pos=${fmtPosCovered}/${pos.length} (${((fmtPosCovered / Math.max(1, pos.length)) * 100).toFixed(1)}%), neg=${fmtNegHit}/${neg.length} (${((fmtNegHit / Math.max(1, neg.length)) * 100).toFixed(1)}%)`,
  );
  console.log('   Positives by shape:', posByShape);
  console.log('   Positives by lengthBucket:', posByBucket);
  console.log('   Positives by contextIdx:', posByContext);
  console.log('   Positives hit layers:', posByLayer);
  console.log('   Negatives by category:', negByCat);
  if (posFailures.length > 0) {
    console.log('   Positive failures:');
    for (const f of posFailures) {
      console.log(`     - ${f.id} [${f.shape}, ${f.lengthBucket}, ctx=${f.contextIdx}, len=${f.secretLen}] secret=${f.secret} hits=${JSON.stringify(f.hits)}`);
    }
  }
  if (negFailures.length > 0) {
    console.log('   Negative false positives:');
    for (const f of negFailures) {
      console.log(`     - ${f.id} [${f.category}] hits=${JSON.stringify(f.hits)}`);
    }
  }
}

if (splitFilter === 'tune' || splitFilter === 'all') {
  evalStatisticalSplit('tune');
}
if (splitFilter === 'holdout' || splitFilter === 'all') {
  evalStatisticalSplit('holdout');
}

if (dataset.versionedIdentifierPositives?.length) {
  const samples = dataset.versionedIdentifierPositives;
  const covered = samples.filter(({ text, secret }) => {
    const res = makeRedactor().redact(text);
    return isCompletelyCovered(text, secret, res.hits, res.text);
  }).length;
  console.log(`Version-shaped positive coverage: ${covered}/${samples.length}`);
}

if (dataset.uuidContextPositives?.length) {
  const samples = dataset.uuidContextPositives;
  const covered = samples.filter(({ text, secret }) => {
    const res = makeRedactor().redact(text);
    return isCompletelyCovered(text, secret, res.hits, res.text);
  }).length;
  console.log(`UUID context positive coverage: ${covered}/${samples.length}`);
}

// Neutral hash / UUID samples
console.log('\n=== Neutral Hash / UUID Samples (not scored) ===');
for (const n of dataset.neutralSamples) {
  const res = makeRedactor().redact(n.text);
  console.log(
    `  - ${n.id} (${n.kind}): masked=${res.hits.length > 0} hits=${res.hits.map((h) => `${h.layer}:${h.ruleId}`).join(',') || 'none'}`,
  );
}

// Structured proxy & SiYuan conf.json positives
console.log('\n=== Structured Proxy & SiYuan conf.json Positives ===');
for (const sp of dataset.structuredPositives) {
  const res = makeRedactor().redact(sp.text);
  const fmtHits = runFormatOnly(sp.text);
  const missed = sp.secrets.filter((sec) => !isCompletelyCovered(sp.text, sec, res.hits, res.text));
  const fmtCovered = sp.secrets.filter((sec) => isCompletelyCovered(sp.text, sec, fmtHits)).length;
  const coveredCount = sp.secrets.length - missed.length;
  console.log(
    `  - ${sp.id}: ${coveredCount}/${sp.secrets.length} secrets covered (hits=${res.hits.length}, formatOnly=${fmtCovered}/${sp.secrets.length})${missed.length > 0 ? ' MISSED=' + JSON.stringify(missed) : ''}`,
  );
}

// Sequence scenarios
if (Array.isArray(dataset.sequenceScenarios) && dataset.sequenceScenarios.length > 0) {
  console.log('\n=== Sequence Scenarios (PTC JSON / read->edit / long stderr / warm vault) ===');
  let seqPass = 0;
  for (const sc of dataset.sequenceScenarios) {
    const redactor = makeRedactor();
    let ok = true;
    const issues = [];

    if (sc.kind === 'read-edit') {
      const res = redactor.redact(sc.text);
      for (const sec of sc.mustMask) {
        if (!isCompletelyCovered(sc.text, sec, res.hits, res.text)) {
          ok = false;
          issues.push(`secret not completely covered in read output: ${sec}`);
        }
      }
      if (!res.text.includes(sc.editTarget.oldLineSearch)) {
        ok = false;
        issues.push('target edit line was altered unexpectedly');
      } else {
        const updatedRedacted = res.text.replace(sc.editTarget.oldLineSearch, sc.editTarget.newLineReplace);
        const restoredOld = redactor.restore(res.text);
        const restoredNew = redactor.restore(updatedRedacted);
        const expectedNew = sc.text.replace(sc.editTarget.oldLineSearch, sc.editTarget.newLineReplace);
        if (restoredOld.unresolved.length > 0 || restoredOld.value !== sc.text) {
          ok = false;
          issues.push(`restore(redactedOld) mismatch: unresolved=${JSON.stringify(restoredOld.unresolved)}`);
        }
        if (restoredNew.unresolved.length > 0 || restoredNew.value !== expectedNew) {
          ok = false;
          issues.push(`restore(redactedNew) mismatch: unresolved=${JSON.stringify(restoredNew.unresolved)}`);
        }
      }
    } else {
      for (let i = 0; i < sc.steps.length; i++) {
        const step = sc.steps[i];
        if (step.type === 'redactResult') {
          if (typeof redactor.redactResult !== 'function') {
            ok = false;
            issues.push(`step ${i}: redactor.redactResult is not implemented`);
            continue;
          }
          const out = redactor.redactResult(step.parts);
          const combined = [...out.parts.texts, ...out.parts.values.map((v) => JSON.stringify(v))].join('\n');
          for (const sec of step.mustMask) {
            if (combined.includes(sec)) {
              ok = false;
              issues.push(`step ${i}: leaked ${sec} in ResultParts`);
            }
          }
          for (const keep of step.mustPreserve ?? []) {
            if (!combined.includes(keep)) {
              ok = false;
              issues.push(`step ${i}: lost preserved value ${keep}`);
            }
          }
        } else {
          const res = redactor.redact(step.text);
          for (const sec of step.mustMask) {
            if (!isCompletelyCovered(step.text, sec, res.hits, res.text)) {
              ok = false;
              issues.push(`step ${i}: secret ${sec} not completely covered`);
            }
          }
          for (const keep of step.mustPreserve ?? []) {
            if (!res.text.includes(keep)) {
              ok = false;
              issues.push(`step ${i}: lost preserved value ${keep}`);
            }
          }
        }
      }
    }

    if (ok) seqPass++;
    console.log(`  - ${sc.id} (${sc.kind}): ${ok ? 'PASS' : 'FAIL'}${issues.length > 0 ? ' -> ' + issues.join('; ') : ''}`);
  }
  console.log(`  Sequence total: ${seqPass}/${dataset.sequenceScenarios.length}`);
}

// Gitleaks tps/fps evaluation (when downloaded)
function findCompiledRulesForGitleaksId(ruleId) {
  const exact = compiledFormats.filter((r) => r.id === ruleId);
  if (exact.length > 0) return exact;
  return compiledFormats.filter(
    (r) => r.id.startsWith(ruleId + '-') && /^\d+$/.test(r.id.slice(ruleId.length + 1)),
  );
}

const glSamplesPath = join(ROOT, 'eval', 'downloads', 'gitleaks-samples.json');
if (existsSync(glSamplesPath)) {
  const glSamples = JSON.parse(readFileSync(glSamplesPath, 'utf8'));
  let tpTotal = 0;
  let formatTpHit = 0;
  let allTpCovered = 0;
  let fpTotal = 0;
  let formatFpAny = 0;
  let formatFpSameRule = 0;
  let allFpHit = 0;
  let skippedRules = 0;
  const fpLayerAttribution = {};
  const missedTps = [];
  const formatFalsePos = [];
  const allFalsePos = [];

  for (const entry of glSamples) {
    const matchingRules = findCompiledRulesForGitleaksId(entry.ruleId);
    if (matchingRules.length === 0) {
      skippedRules++;
      continue;
    }
    const matchingRuleIds = new Set(matchingRules.map((r) => `format:${r.id}`));
    const tps = entry.tps ?? Object.values(entry.pathTps ?? {});
    const fps = entry.fps ?? Object.values(entry.pathFps ?? {});

    for (const tp of tps) {
      tpTotal++;
      const scopes = parseStructuredDocuments(tp)?.scopes ?? [];
      const lower = tp.toLowerCase();
      const expectedHits = scanFormatRules(tp, lower, matchingRules, scopes);
      const allFormatHits = scanFormatRules(tp, lower, compiledFormats, scopes);

      const fmtMatchedExpected =
        expectedHits.length > 0 &&
        expectedHits.every((exp) =>
          allFormatHits.some(
            (h) => matchingRuleIds.has(h.ruleId) && h.start <= exp.start && h.end >= exp.end,
          ),
        );
      if (fmtMatchedExpected) {
        formatTpHit++;
      } else if (missedTps.length < 30) {
        missedTps.push({
          ruleId: entry.ruleId,
          expectedCount: expectedHits.length,
          formatHits: allFormatHits.map((h) => `${h.ruleId}@${h.start}:${h.end}`),
          sample: tp.slice(0, 100),
        });
      }

      const res = makeRedactor().redact(tp);
      const coveredAll =
        expectedHits.length > 0 &&
        expectedHits.every((exp) => isCompletelyCovered(tp, exp.value, res.hits, res.text));
      if (coveredAll) {
        allTpCovered++;
      }
    }

    for (const fp of fps) {
      fpTotal++;
      const scopes = parseStructuredDocuments(fp)?.scopes ?? [];
      const allFormatHits = scanFormatRules(fp, fp.toLowerCase(), compiledFormats, scopes);
      if (allFormatHits.length > 0) {
        formatFpAny++;
        if (allFormatHits.some((h) => matchingRuleIds.has(h.ruleId))) {
          formatFpSameRule++;
        }
        if (formatFalsePos.length < 30) {
          formatFalsePos.push({
            ruleId: entry.ruleId,
            hits: allFormatHits.map((h) => h.ruleId),
            sample: fp.slice(0, 100),
          });
        }
      }

      const res = makeRedactor().redact(fp);
      if (res.hits.length > 0) {
        allFpHit++;
        const layerKey = [...new Set(res.hits.map((h) => h.layer))].sort().join('+');
        fpLayerAttribution[layerKey] = (fpLayerAttribution[layerKey] ?? 0) + 1;
        if (allFalsePos.length < 30) {
          allFalsePos.push({
            ruleId: entry.ruleId,
            layers: layerKey,
            hits: res.hits.map((h) => `${h.layer}:${h.ruleId}`),
            sample: fp.slice(0, 100),
          });
        }
      }
    }
  }

  console.log('\n=== Gitleaks Rules tps/fps ===');
  console.log(
    `  Imported rules matched: ${glSamples.length - skippedRules}/${glSamples.length} (skipped ${skippedRules} excluded/path-only)`,
  );
  console.log(
    `  Format-only TP (designated rule hit rate): ${formatTpHit}/${tpTotal} (${((formatTpHit / Math.max(1, tpTotal)) * 100).toFixed(1)}%)`,
  );
  console.log(
    `  All-layers TP (designated-rule span covered):      ${allTpCovered}/${tpTotal} (${((allTpCovered / Math.max(1, tpTotal)) * 100).toFixed(1)}%)`,
  );
  console.log(
    `  Format-only FP (any format rule hit):              ${formatFpAny}/${fpTotal} (${((formatFpAny / Math.max(1, fpTotal)) * 100).toFixed(1)}%), same-rule=${formatFpSameRule}/${fpTotal}`,
  );
  console.log(
    `  All-layers FP rate:                                ${allFpHit}/${fpTotal} (${((allFpHit / Math.max(1, fpTotal)) * 100).toFixed(1)}%)`,
  );
  console.log('  All-layers FP layered attribution:', fpLayerAttribution);
  if (missedTps.length > 0) console.log('  Missed format TPs:', missedTps);
  if (formatFalsePos.length > 0) console.log('  Format-only FPs:', formatFalsePos);
  if (allFalsePos.length > 0) console.log('  Sample all-layers FPs:', allFalsePos.slice(0, 10));
}

// Loghub 2k evaluation
const loghubDir = join(ROOT, 'eval', 'downloads', 'loghub');
if (existsSync(loghubDir)) {
  const files = ['Linux_2k.log', 'OpenSSH_2k.log', 'Apache_2k.log', 'Hadoop_2k.log'];
  const allLoghubHits = [];
  console.log('\n=== Loghub 2k Background Negatives ===');
  for (const fname of files) {
    const p = join(loghubDir, fname);
    if (!existsSync(p)) continue;
    const lines = readFileSync(p, 'utf8').split('\n').filter(Boolean);
    let hitLines = 0;
    let totalHits = 0;
    const byLayer = {};
    let fmtHitLines = 0;
    for (let i = 0; i < lines.length; i++) {
      const fmtHits = runFormatOnly(lines[i]);
      if (fmtHits.length > 0) fmtHitLines++;
      const res = makeRedactor().redact(lines[i]);
      if (res.hits.length > 0) {
        hitLines++;
        totalHits += res.hits.length;
        for (const h of res.hits) {
          byLayer[h.layer] = (byLayer[h.layer] ?? 0) + 1;
          allLoghubHits.push({
            file: fname,
            line: i + 1,
            layer: h.layer,
            ruleId: h.ruleId,
            matched: lines[i].slice(h.start, h.end),
            context: lines[i],
          });
        }
      }
    }
    console.log(
      `  - ${fname}: ${hitLines}/${lines.length} lines hit (${((hitLines / lines.length) * 100).toFixed(2)}%), formatOnlyLines=${fmtHitLines}, totalHits=${totalHits}, layers=${JSON.stringify(byLayer)}`,
    );
  }
  const hitsDumpPath = join(ROOT, 'eval', 'downloads', 'loghub-hits.json');
  writeFileSync(hitsDumpPath, JSON.stringify(allLoghubHits, null, 2));
  console.log(`  Dumped ${allLoghubHits.length} Loghub hits to ${hitsDumpPath} for manual audit.`);
}

// Optional comparison with gitleaks binary on dataset
const gitleaksBin = join(ROOT, 'eval', 'downloads', 'gitleaks-bin');
if (existsSync(gitleaksBin) && splitFilter !== 'tune') {
  const tmpDir = mkdtempSync(join(tmpdir(), 'dsh-gl-cmp-'));
  try {
    const reportPath = join(tmpDir, 'report.json');
    const sampleDir = join(tmpDir, 'samples');
    execFileSync('mkdir', ['-p', join(sampleDir, 'pos'), join(sampleDir, 'neg'), join(sampleDir, 'struct')]);

    const holdoutPos = dataset.statisticalPositives.filter((s) => s.split === 'holdout');
    const holdoutNeg = dataset.statisticalNegatives.filter((s) => s.split === 'holdout');
    for (const s of holdoutPos) writeFileSync(join(sampleDir, 'pos', `${s.id}.txt`), s.text);
    for (const s of holdoutNeg) writeFileSync(join(sampleDir, 'neg', `${s.id}.txt`), s.text);
    for (const s of dataset.structuredPositives) {
      const ext = s.id.endsWith('conf') ? 'json' : s.id.endsWith('yaml') ? 'yaml' : 'txt';
      writeFileSync(join(sampleDir, 'struct', `${s.id}.${ext}`), s.text);
    }

    execFileSync(
      gitleaksBin,
      ['dir', sampleDir, '--no-banner', '--exit-code', '0', '--report-format', 'json', '--report-path', reportPath],
      { stdio: 'ignore' },
    );
    const findings = JSON.parse(readFileSync(reportPath, 'utf8') || '[]');
    const posMatchedFiles = new Set(findings.filter((f) => f.File.includes('/pos/')).map((f) => f.File));
    const negMatchedFiles = new Set(findings.filter((f) => f.File.includes('/neg/')).map((f) => f.File));
    const structFindings = findings.filter((f) => f.File.includes('/struct/'));

    console.log('\n=== Baseline Comparison: gitleaks-bin (default config) on holdout + structured ===');
    console.log(`  gitleaks holdout positives hit: ${posMatchedFiles.size}/${holdoutPos.length}`);
    console.log(`  gitleaks holdout negatives hit: ${negMatchedFiles.size}/${holdoutNeg.length}`);
    console.log(`  gitleaks structured total findings: ${structFindings.length}`);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}
