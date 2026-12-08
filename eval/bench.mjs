#!/usr/bin/env node
// Latency benchmark: measure redact() time on 100 KB ordinary text and 100 KB mixed text.

import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createMemoryVault,
  createRedactor,
  loadFormatRules,
  loadRuleFile,
} from '../dist/engine/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const rules = loadRuleFile(join(ROOT, 'rules', 'redaction-rules.yaml'));
const formats = loadFormatRules(join(ROOT, 'rules', 'gitleaks.generated.json'));
const vault = createMemoryVault();
const redactor = createRedactor({ rules, formats, vault });

// Warm up lazy cl100k_base tokenizer.
redactor.redact('warmup text initialization');

const ordinaryLine =
  '2026-12-08T23:10:05.123Z INFO worker-01 completed request_handler /api/v2/items?page=1&limit=50 status=200 duration=14ms\n';
const ordinary100KB = ordinaryLine.repeat(Math.ceil((100 * 1024) / ordinaryLine.length)).slice(0, 100 * 1024);

const mixedLine =
  '2026-12-08 INFO user=alice path=/home/dev/project/src/index.ts identifier=connectionPoolTimeout token=aB3dE7gH9jK2mN5pQ8rS\n';
const mixed100KB = mixedLine.repeat(Math.ceil((100 * 1024) / mixedLine.length)).slice(0, 100 * 1024);

function bench(label, input, runs = 5) {
  const times = [];
  let lastResult;
  for (let i = 0; i < runs; i++) {
    const r = createRedactor({ rules, formats, vault: createMemoryVault() });
    const t0 = performance.now();
    lastResult = r.redact(input);
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  console.log(
    `${label}: size=${(Buffer.byteLength(input) / 1024).toFixed(1)}KB median=${times[Math.floor(runs / 2)].toFixed(2)}ms min=${times[0].toFixed(2)}ms max=${times[runs - 1].toFixed(2)}ms hits=${lastResult.hits.length}`,
  );
}

bench('ordinary-100KB', ordinary100KB);
bench('mixed-100KB', mixed100KB);
