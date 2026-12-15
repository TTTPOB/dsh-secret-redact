import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, it } from 'node:test';
import type { FormatRule, RuleFile } from '../../src/contracts.ts';
import { loadRulesPatch, validateRuleFiles } from '../../src/engine/patch.ts';
import { loadFormatRules, loadRuleFile } from '../../src/engine/rule-files.ts';

const dir = mkdtempSync(join(tmpdir(), 'rules-patch-'));
after(() => rmSync(dir, { recursive: true, force: true }));
const path = join(dir, 'patch.yaml');
const rules: RuleFile = {
  version: 1,
  generic: {
    keys: ['first', 'second'], headers: ['header'], envSuffixes: [], queryParams: [],
    cliFlags: [{ command: 'tool', flags: ['-a'] }, { command: 'tool', subcommand: 'push', flags: ['-p'] }],
  },
  software: [{
    id: 'app', sources: [{ url: 'https://example.test', version: 'old' }],
    paths: [{ path: 'a.b', note: 'old' }, { path: 'c' }],
  }],
  formats: [{ id: 'custom', source: 'local', pattern: '(abc)', secretGroup: 1 }],
  notSecret: { keys: ['visible_key'], formats: [] },
  noSecrets: [{ software: 'other', reason: 'old' }],
};
const imported: FormatRule[] = [
  { id: 'upstream', source: 'sample', pattern: 'abc', allowlist: { regexes: ['abc'], stopwords: ['word'] } },
];

function apply(yaml: string, baseline = rules, formats = imported) {
  writeFileSync(path, yaml);
  return loadRulesPatch(path, baseline, formats);
}

it('defaults omitted baseline sections but rejects malformed or unknown fields before normalization', () => {
  const load = (body: string) => {
    writeFileSync(path, `version: 1\n${body}`);
    return loadRuleFile(path);
  };
  const empty = load('');
  assert.deepEqual(load('generic: { keys: [example] }'), {
    ...empty, generic: { ...empty.generic, keys: ['example'] },
  });
  assert.deepEqual(empty.notSecret.keys, []);
  assert.deepEqual(empty.generic.cliFlags, []);
  for (const body of [
    'generic: oops', 'generic: []', 'generic: null', 'generic: { keeys: [x] }',
    'generic: { keys: null }', 'notSecret: false', 'notSecret: []', 'notSecret: null',
    'notSecret: { format: [] }', 'notSecret: { formats: null }', 'software: null',
    'formats: null', 'noSecrets: null', 'softwares: []', 'gitleaks: []',
  ]) assert.throws(() => load(body), body);
  for (const yaml of ['generic: !oops { keys: [sample-value] }', 'generic: [sample-value']) {
    assert.throws(() => load(yaml), error => error instanceof Error && !error.message.includes('sample-value'));
  }
});

it('checks complete external files before reload even without a patch', () => {
  assert.doesNotThrow(() => validateRuleFiles(rules, imported));
  assert.throws(() => validateRuleFiles(rules, [{ ...imported[0], pattern: '' }]));
  assert.throws(() => validateRuleFiles(rules, [{ ...imported[0], pattern: '[' }]));
  assert.throws(() => validateRuleFiles(rules, rules.formats));
});

it('preserves all bundled rule fields and identities when applying an empty overlay', () => {
  const baseline = loadRuleFile('rules/redaction-rules.yaml');
  const formats = loadFormatRules('rules/gitleaks.generated.json');
  assert.deepEqual(apply('version: 1', baseline, formats), { rules: baseline, formats });
});

it('merges nested identities in order, deletes selected rows and keeps independent copies', () => {
  const before = structuredClone({ rules, imported });
  const result = apply(`version: 1
generic:
  keys: { $remove: [first], $add: [second, third] }
  headers: [replacement]
  cliFlags:
    - command: tool
      subcommand: push
      flags: { $add: [-q] }
software:
  - id: app
    sources: [{ url: 'https://example.test', version: new }]
    paths: [{ path: a.b, note: new }, { path: c, $delete: true }, { path: d }]
    envVars: { $add: [ENV] }
  - id: extra
    sources: [{ url: local }]
    paths: []
noSecrets: [{ software: other, reason: new }]
gitleaks:
  - id: upstream
    allowlist: { stopwords: { $add: [another] } }
formats: [{ id: custom, pattern: '(xyz)' }]
notSecret: { formats: [{ id: sample, pattern: xyz }] }`);
  const { generic, software, noSecrets, formats, notSecret } = result.rules;
  assert.deepEqual(generic.keys, ['second', 'third']);
  assert.deepEqual(generic.headers, ['replacement']);
  assert.deepEqual(generic.cliFlags.map(row => row.flags), [['-a'], ['-p', '-q']]);
  assert.deepEqual(software.map(row => row.id), ['app', 'extra']);
  assert.deepEqual(software[0].sources, [{ url: rules.software[0].sources[0].url, version: 'new' }]);
  assert.deepEqual(software[0].paths, [{ path: 'a.b', note: 'new' }, { path: 'd' }]);
  assert.deepEqual(software[0].envVars, ['ENV']);
  assert.deepEqual(noSecrets, [{ software: 'other', reason: 'new' }]);
  assert.deepEqual(formats, [{ ...rules.formats[0], pattern: '(xyz)' }]);
  assert.deepEqual(notSecret.formats, [{ id: 'sample', pattern: 'xyz' }]);
  assert.deepEqual(result.formats[0].allowlist, { regexes: ['abc'], stopwords: ['word', 'another'] });
  result.formats[0].allowlist!.regexes!.push('changed');
  generic.cliFlags[0].flags.push('changed');
  assert.deepEqual({ rules, imported }, before);
});

it('replaces arrays and objects literally, while a plain empty object list retains the baseline', () => {
  const result = apply(`version: 1
software: []
formats: { $replace: [] }
generic: { keys: { $replace: [only] } }
gitleaks: [{ id: upstream, allowlist: { $replace: { stopwords: [only] } } }]`);
  assert.deepEqual(result.rules.software, rules.software);
  assert.deepEqual(result.rules.formats, []);
  assert.deepEqual(result.rules.generic.keys, ['only']);
  assert.deepEqual(result.formats[0].allowlist, { stopwords: ['only'] });
});

it('rejects invalid patches without changing earlier rows or including values in errors', () => {
  const before = structuredClone({ rules, imported });
  for (const yaml of [
    '', 'version: 2', 'version: 1\nversion: 1', 'version: 1\ngeneric: [sample-value',
    ...[
      'unknown: sample-value', 'generic: { typo: [] }', 'generic: { keys: null }',
      'generic: { keys: { $add: [1] } }', 'generic: { keys: { $add: [x], $remove: [x] } }',
      'generic: { keys: { $replace: [], $add: [] } }', 'generic: { keys: [visibleKey] }',
      'generic: { cliFlags: [{ command: other }] }', 'software: [{ id: extra, paths: [] }]',
      'software: [{ id: app, paths: [{ path: "a[" }] }]', 'software: [{ id: app }, { id: app }]',
      'software: [{ id: app, $delete: true, paths: [] }]', 'software: [{ id: missing, $delete: true }]',
      'software: [{ id: app, $delete: false }]', 'noSecrets: [{ software: new }]',
      'formats: [{ id: custom, pattern: xyz }]', 'formats: [{ id: upstream, pattern: abc, source: sample }]',
      'formats: { $replace: [{ id: custom, pattern: abc }] }', 'gitleaks: [{ id: upstream, entropy: .nan }]',
      'gitleaks: [{ id: upstream, allowlist: { regexes: ["sample-value["] } }]',
      'gitleaks: [{ id: upstream, bogus: true }]', 'notSecret: { formats: [{ id: none }] }',
    ].map(line => `version: 1\n${line}`),
  ]) {
    assert.throws(() => apply(yaml), error => error instanceof Error && !error.message.includes('sample-value'), yaml);
  }
  assert.deepEqual({ rules, imported }, before);
});