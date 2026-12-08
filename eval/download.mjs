#!/usr/bin/env node
// Download external evaluation datasets into eval/downloads/ (git-ignored):
// 1. gitleaks pinned commit 5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c (rules tps/fps + binary)
// 2. Loghub 2k log samples (Linux, OpenSSH, Apache, Hadoop)

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DL_DIR = join(ROOT, 'eval', 'downloads');
const LOGHUB_DIR = join(DL_DIR, 'loghub');
const GITLEAKS_COMMIT = '5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c';
const GITLEAKS_DIR = join(DL_DIR, `gitleaks-${GITLEAKS_COMMIT}`);
const GITLEAKS_TAR = join(DL_DIR, 'gitleaks-5f6ec56.tar.gz');

mkdirSync(DL_DIR, { recursive: true });
mkdirSync(LOGHUB_DIR, { recursive: true });

function downloadFile(url, dest) {
  if (existsSync(dest)) return;
  console.log(`Downloading ${url} -> ${dest}`);
  execFileSync('curl', ['-fsSL', '-o', dest, url], { stdio: 'inherit' });
}

// 1. Loghub 2k samples
const loghubFiles = ['Linux', 'OpenSSH', 'Apache', 'Hadoop'];
for (const name of loghubFiles) {
  const url = `https://raw.githubusercontent.com/logpai/loghub/master/${name}/${name}_2k.log`;
  downloadFile(url, join(LOGHUB_DIR, `${name}_2k.log`));
}

// 2. Gitleaks source at pinned commit
if (!existsSync(GITLEAKS_DIR)) {
  downloadFile(
    `https://github.com/gitleaks/gitleaks/archive/${GITLEAKS_COMMIT}.tar.gz`,
    GITLEAKS_TAR,
  );
  execFileSync('tar', ['-xzf', GITLEAKS_TAR, '-C', DL_DIR], { stdio: 'inherit' });
}

// Adjust go.mod version if local Go toolchain is 1.24.x < 1.24.11.
const goModPath = join(GITLEAKS_DIR, 'go.mod');
const goMod = readFileSync(goModPath, 'utf8');
if (/^go 1\.24\.11$/m.test(goMod)) {
  writeFileSync(goModPath, goMod.replace(/^go 1\.24\.11$/m, 'go 1.24.4'));
}

let hasGo = false;
try {
  execFileSync('go', ['version'], { stdio: 'ignore' });
  hasGo = true;
} catch {
  hasGo = false;
}

const gitleaksBin = join(DL_DIR, 'gitleaks-bin');
const samplesOut = join(DL_DIR, 'gitleaks-samples.json');

if (hasGo) {
  const goEnv = {
    ...process.env,
    GOTOOLCHAIN: 'local',
    GOPROXY: process.env.GOPROXY || 'https://goproxy.cn,direct',
  };

  if (!existsSync(gitleaksBin)) {
    console.log('Building pinned gitleaks binary...');
    execFileSync('go', ['build', '-o', gitleaksBin, '.'], {
      cwd: GITLEAKS_DIR,
      env: goEnv,
      stdio: 'inherit',
    });
  }

  // Inject a temporary sample recorder into cmd/generate/config/utils/validate.go
  // and run cmd/generate/config to capture every rule's tps/fps (including secrets.NewSecret).
  const validatePath = join(GITLEAKS_DIR, 'cmd', 'generate', 'config', 'utils', 'validate.go');
  const validateOrig = readFileSync(validatePath, 'utf8');
  const dumpHelperPath = join(GITLEAKS_DIR, 'cmd', 'generate', 'config', 'utils', 'dump_samples.go');
  writeFileSync(
    dumpHelperPath,
    `package utils

import (
\t"encoding/json"
\t"os"
\t"sync"
)

type SampleEntry struct {
\tRuleID  string            \`json:"ruleId"\`
\tHasPath bool              \`json:"hasPath"\`
\tTPS     []string          \`json:"tps"\`
\tFPS     []string          \`json:"fps"\`
\tPathTPS map[string]string \`json:"pathTps,omitempty"\`
\tPathFPS map[string]string \`json:"pathFps,omitempty"\`
}

var (
\tsampleMu  sync.Mutex
\tsamples   []SampleEntry
)

func RecordSamples(ruleId string, hasPath bool, tps []string, fps []string, pathTps map[string]string, pathFps map[string]string) {
\tsampleMu.Lock()
\tdefer sampleMu.Unlock()
\tsamples = append(samples, SampleEntry{
\t\tRuleID:  ruleId,
\t\tHasPath: hasPath,
\t\tTPS:     tps,
\t\tFPS:     fps,
\t\tPathTPS: pathTps,
\t\tPathFPS: pathFps,
\t})
\tif outPath := os.Getenv("GITLEAKS_SAMPLES_OUT"); outPath != "" {
\t\tb, _ := json.MarshalIndent(samples, "", "  ")
\t\t_ = os.WriteFile(outPath, b, 0644)
\t}
}
`,
  );

  let patchedValidate = validateOrig;
  if (!patchedValidate.includes('RecordSamples(')) {
    patchedValidate = patchedValidate
      .replace(
        'func Validate(rule config.Rule, truePositives []string, falsePositives []string) *config.Rule {',
        'func Validate(rule config.Rule, truePositives []string, falsePositives []string) *config.Rule {\n\tRecordSamples(rule.RuleID, rule.Path != nil, truePositives, falsePositives, nil, nil)',
      )
      .replace(
        'func ValidateWithPaths(rule config.Rule, truePositives map[string]string, falsePositives map[string]string) *config.Rule {',
        'func ValidateWithPaths(rule config.Rule, truePositives map[string]string, falsePositives map[string]string) *config.Rule {\n\tRecordSamples(rule.RuleID, true, nil, nil, truePositives, falsePositives)',
      );
    writeFileSync(validatePath, patchedValidate);
  }

  console.log('Extracting gitleaks tps/fps via Go generator...');
  const tempToml = join(DL_DIR, 'gitleaks.tmp.toml');
  execFileSync('go', ['run', '.', tempToml], {
    cwd: join(GITLEAKS_DIR, 'cmd', 'generate', 'config'),
    env: { ...goEnv, GITLEAKS_SAMPLES_OUT: samplesOut },
    stdio: 'inherit',
  });
  console.log(`Saved gitleaks samples to ${samplesOut}`);
} else {
  console.log('Go toolchain not found; skipping gitleaks Go sample generation.');
}
