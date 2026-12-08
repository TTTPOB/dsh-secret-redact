import assert from 'node:assert/strict';
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { parse as parseYaml } from 'yaml';
import { findCapturingGroups } from '../../scripts/import-gitleaks.mjs';
import { createMemoryVault, createRedactor, loadRuleFile } from '../../src/engine/index.ts';

const rules = loadRuleFile('rules/redaction-rules.yaml');

it('keeps supported DSH handles and spill paths usable in tool outputs', () => {
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  const hex = (bytes: number) => randomBytes(bytes).toString('hex');
  for (const id of [
    `session-${randomUUID()}`,
    `session-${hex(16)}`,
    `worker-${randomInt(1, 1000)}-session-${randomUUID()}`,
    `goal-${randomUUID()}`,
    `bash-${hex(8)}`,
    `bash-${hex(16)}`,
    `workflow-${hex(8)}`,
    `pty-send-${hex(8)}`,
    `session-${hex(6)}/${hex(6)}-bash~0020output`,
    `dsh-subprocess-${randomInt(100, 10000)}-${randomInt(1, 100)}-${hex(6)}-stderr.log`,
  ]) {
    const source = `reported: ${id}`;
    assert.equal(redactor.redact(source).text, source);
    const value = { identifier: id };
    assert.deepEqual(redactor.redactResult({ texts: [], values: [value] }).parts.values, [value]);
  }
});

it('keeps ordinary UUIDs in logs and structured values but masks a sensitive field', () => {
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  const uuid = randomUUID();
  const log = `received message ${uuid}`;
  const info = { messageId: uuid };
  assert.equal(redactor.redact(log).text, log);
  assert.equal(redactor.redact(JSON.stringify(info)).text, JSON.stringify(info));
  assert.deepEqual(redactor.redactResult({ texts: [], values: [info] }).parts.values, [info]);
  const input = JSON.stringify({ password: uuid });
  const result = redactor.redact(input);
  assert.ok(!result.text.includes(uuid));
  assert.equal(redactor.restore(result.text).value, input);
  assert.ok(!redactor.redact(log).text.includes(uuid), 'known-value propagation still applies');
});

it('masks Mihomo TUIC outbound UUIDs and inbound passwords without changing keys', () => {
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  const outbound = randomUUID();
  const inbound = randomUUID();
  const password = randomBytes(2).toString('hex');
  const source = JSON.stringify({
    proxies: [{ type: 'tuic', uuid: outbound }],
    listeners: [{ type: 'tuic', users: { [inbound]: password } }],
  });
  const result = redactor.redact(source);
  assert.deepEqual(result.hits.map(({ start, end }) => source.slice(start, end)), [outbound, password]);
  assert.ok(result.text.includes(inbound));
  assert.equal(redactor.restore(result.text).value, source);
});

it('masks UUID credentials in scoped proxy sharing protocols', () => {
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  for (const scheme of ['vless', 'trojan', 'tuic', 'hy2', 'ss']) {
    const uuid = randomUUID();
    const source = `${scheme}://${uuid}@edge.example.test:443#test`;
    const result = redactor.redact(source);
    assert.ok(!result.text.includes(uuid));
    assert.equal(redactor.restore(result.text).value, source);
  }
  const payload = Buffer.from(JSON.stringify({ id: randomUUID(), add: 'edge.example.test' })).toString('base64');
  const source = `vmess://${payload}`;
  const result = redactor.redact(source);
  assert.ok(!result.text.includes(payload));
  assert.equal(redactor.restore(result.text).value, source);
});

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
