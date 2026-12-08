import assert from 'node:assert/strict';
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { parse as parseYaml } from 'yaml';
import { findCapturingGroups } from '../../scripts/import-gitleaks.mjs';
import { createMemoryVault, createRedactor, loadFormatRules, loadRuleFile } from '../../src/engine/index.ts';
import { compileFormatRules, scanFormatRules } from '../../src/engine/format.ts';
import { parseStructuredDocuments } from '../../src/engine/structured.ts';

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

it('keeps DSH integration and provider IDs intact in logs and structured values', () => {
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  const hex = (bytes: number) => randomBytes(bytes).toString('hex');
  const base62 = () => hex(11).replace(/[a-f]/g, (ch) => ch.toUpperCase());
  const call = `call_${hex(16)}`;
  const item = `fc_${hex(25)}`;
  const tool = `toolu_01${base62()}`;
  for (const id of [
    `webhook-${randomUUID()}`,
    `schedule-${randomUUID()}`,
    `mod-${randomUUID()}`,
    call,
    `call_${randomBytes(17).toString('base64url')}`,
    `call_${hex(12)}`,
    `call_${randomBytes(20).toString('base64url')}`,
    `call_${randomBytes(22).toString('base64url')}`,
    item,
    tool,
    `srvtoolu_01${base62()}`,
    `resp_${hex(16)}`,
    `msg_${hex(25)}`,
    `msg_01${base62()}`,
    `rs_${hex(25)}`,
    `rs_${randomBytes(31).toString('base64url').slice(0, 41)}`,
    `${call}|${item}`,
    `${tool}|${item}:ptc:${randomInt(1, 99)}:ptc:${randomInt(1, 99)}`,
  ]) {
    for (const source of [`reported: ${id}.`, JSON.stringify({ identifier: id })]) {
      assert.equal(redactor.redact(source).text, source);
    }
    const value = { identifier: id };
    assert.deepEqual(redactor.redactResult({ texts: [], values: [value] }).parts.values, [value]);
  }
});

it('does not exempt malformed, embedded, or credential-field provider IDs', () => {
  const redactor = createRedactor({
    rules, formats: [], vault: createMemoryVault(), statistical: { maxCharsPerToken: 5 },
  });
  const call = `call_${randomBytes(16).toString('hex')}`;
  const item = `fc_${randomBytes(16).toString('hex')}`;
  for (const value of [
    `other${call}`,
    `${call}x`,
    `call_${randomBytes(13).toString('hex')}`,
    `${call}:ptc:bad`,
    `${call}|sk-${randomBytes(16).toString('hex')}`,
    `other_${randomBytes(12).toString('hex')}|${item}`,
  ]) {
    const source = `reported: ${value}`;
    const result = redactor.redact(source);
    assert.ok(!result.text.includes(value));
    assert.equal(redactor.restore(result.text).value, source);
  }
  const source = JSON.stringify({ password: call });
  assert.ok(!redactor.redact(source).text.includes(call));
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

it('masks sing-box and Xray authentication identifiers only on verified protocol paths', () => {
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  const secrets: string[] = [];
  const next = () => {
    const uuid = randomUUID();
    secrets.push(uuid);
    return uuid;
  };
  const keep = randomUUID();
  const singProtocols = ['vless', 'vmess', 'tuic'];
  const xrayProtocols = ['vless', 'vmess'];
  const source = JSON.stringify({
    inbounds: [
      ...singProtocols.map(type => ({ type, users: [{ uuid: next() }] })),
      ...xrayProtocols.flatMap(protocol => [
        { protocol, settings: { clients: [{ id: next() }] } },
        { protocol, settings: { users: [{ id: next() }] } },
      ]),
      { type: 'mixed', users: [{ uuid: keep }] },
      { protocol: 'trojan', settings: { clients: [{ id: keep }] } },
    ],
    outbounds: [
      ...singProtocols.map(type => ({ type, uuid: next() })),
      ...xrayProtocols.flatMap(protocol => [
        { protocol, settings: { vnext: [{ users: [{ id: next() }] }] } },
        { protocol, settings: { id: next() } },
      ]),
      { type: 'direct', uuid: keep },
      { protocol: 'freedom', settings: { id: keep } },
    ],
  });
  const result = redactor.redact(source);
  assert.deepEqual(result.hits.map(({ start, end }) => source.slice(start, end)), secrets);
  assert.ok(result.text.includes(keep));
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

  it('never exempts a credential span extracted by a format rule from a positive fixture', () => {
    const imported = loadFormatRules('rules/gitleaks.generated.json');
    const formats = compileFormatRules([...imported, ...rules.formats]);
    const exemptions = rules.notSecret.formats.map(({ id, pattern, flags }) => ({
      id, complete: new RegExp(`^(?:${pattern})$`, (flags ?? '').replace(/[gy]/g, '')),
    }));
    // A raw 40-hex value is treated as a Git hash by statistics, but these
    // contextual formats must still cover it in the final projection.
    const existingGitShaOverlap = new Set([
      'curl-auth-header', 'cisco-meraki-api-key', 'sendbird-access-token', 'sourcegraph-access-token',
    ]);
    const check = (source: string, id: string, matching: typeof formats) => {
      const scopes = parseStructuredDocuments(source)?.scopes ?? [];
      const hits = scanFormatRules(source, source.toLowerCase(), matching, scopes);
      assert.ok(hits.length > 0, `${id} must exercise a credential format`);
      for (const hit of hits) {
        for (const { id: exemptId, complete } of exemptions) {
          if (!complete.test(hit.value)) continue;
          assert.ok(exemptId === 'git-sha1' && existingGitShaOverlap.has(id),
            `${exemptId} exempts a positive for ${id}`);
          const redactor = createRedactor({ rules, formats: imported, vault: createMemoryVault() });
          assert.ok(!redactor.redact(source).text.includes(hit.value), `${id} must override the Git hash exemption`);
        }
      }
    };
    const hex = (bytes: number) => randomBytes(bytes).toString('hex');
    const fixtures = [
      ['sub2api-api-key', `sub2api_api_key: sk-${hex(32)}`],
      ['stripe-access-token', `rk_live_${hex(12)}`],
      ['firecrawl-api-key', `firecrawl_api_key: fc-${hex(16)}`],
      ['github-pat', `ghp_${hex(18)}`],
      ['proxy-share-userinfo', `vless://${randomUUID()}@edge.example.test:443`],
    ];
    for (const [id, source] of fixtures) {
      check(source, id, formats.filter(r => r.id === id));
    }

    // The full public upstream corpus is optional; core fixtures above always run in CI.
    const path = 'eval/downloads/gitleaks-samples.json';
    if (!existsSync(path)) return;
    for (const entry of JSON.parse(readFileSync(path, 'utf8'))) {
      const matching = formats.filter(r => r.id === entry.ruleId ||
        (r.id.startsWith(entry.ruleId + '-') && /^\d+$/.test(r.id.slice(entry.ruleId.length + 1))));
      if (matching.length === 0) continue;
      for (const source of (entry.tps ?? Object.values(entry.pathTps ?? {})) as string[]) {
        check(source, entry.ruleId, matching);
      }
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
