import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { parse as parseYaml } from 'yaml';
import { findCapturingGroups } from '../../scripts/import-gitleaks.mjs';

describe('rule files structural and cross-file invariants', () => {
  const ruleFile = parseYaml(readFileSync('rules/redaction-rules.yaml', 'utf8'));
  const gitleaksRules = JSON.parse(readFileSync('rules/gitleaks.generated.json', 'utf8'));

  it('all FormatRule regexes and allowlists compile and have valid secretGroup bounds', () => {
    const allFormats = [...gitleaksRules, ...(ruleFile.formats ?? [])];
    assert.equal(allFormats.length > 0, true);

    const seenIds = new Set();
    for (const rule of allFormats) {
      assert.equal(typeof rule.id, 'string');
      assert.equal(seenIds.has(rule.id), false, `duplicate FormatRule id: ${rule.id}`);
      seenIds.add(rule.id);

      assert.equal(typeof rule.source, 'string');
      assert.equal(rule.source.length > 0, true, `missing source on ${rule.id}`);

      const re = new RegExp(rule.pattern, rule.flags || '');
      re.exec('');

      if (rule.secretGroup !== undefined) {
        const capCount = findCapturingGroups(rule.pattern).length;
        assert.equal(
          rule.secretGroup >= 1 && rule.secretGroup <= capCount,
          true,
          `${rule.id}: secretGroup ${rule.secretGroup} out of range [1, ${capCount}]`,
        );
      }

      for (const alRe of rule.allowlist?.regexes ?? []) {
        new RegExp(alRe);
      }
    }
  });

  it('all notSecret.formats compile cleanly', () => {
    for (const fmt of ruleFile.notSecret.formats) {
      new RegExp(fmt.pattern, fmt.flags || '');
    }
  });

  it('normalizes key sets cleanly and keeps generic keys disjoint from notSecret keys', () => {
    const notSecretSet = new Set(ruleFile.notSecret.keys);
    for (const k of ruleFile.notSecret.keys) {
      assert.match(k, /^[a-z0-9_]+$/);
    }
    for (const k of ruleFile.generic.keys) {
      assert.match(k, /^[a-z0-9_]+$/);
      assert.equal(notSecretSet.has(k), false, `key ${k} appears in both generic.keys and notSecret.keys`);
    }
    for (const suffix of ruleFile.generic.envSuffixes) {
      assert.match(suffix, /^_[A-Z0-9_]+$/);
    }
    for (const header of ruleFile.generic.headers) {
      assert.equal(header, header.toLowerCase());
    }
    for (const sw of ruleFile.software) {
      for (const k of sw.keys ?? []) {
        assert.match(k, /^[a-z0-9_]+$/);
        assert.equal(notSecretSet.has(k), false, `software ${sw.id} key ${k} conflicts with notSecret.keys`);
      }
    }
  });

  it('software entries distinguish researched vs pending invariants', () => {
    for (const sw of ruleFile.software) {
      if (sw.pending) {
        assert.deepEqual(sw.paths, [], `pending software ${sw.id} should have empty paths`);
      } else {
        assert.equal(Array.isArray(sw.sources) && sw.sources.length > 0, true, `${sw.id} must cite sources`);
      }
    }
  });
});
