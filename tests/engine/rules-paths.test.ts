import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import type { RuleFile } from '../../src/contracts.ts';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import {
  createMemoryVault,
  createRedactor,
  loadFormatRules,
  loadRuleFile,
  normalizeKey,
} from '../../src/engine/index.ts';

function buildFixtureRules(): RuleFile {
  return {
    version: 1,
    generic: {
      keys: ['api_key', 'password', 'obfs_password'],
      envSuffixes: ['_TOKEN', '_PASSWORD'],
      headers: ['authorization', 'x-auth-token', 'cookie'],
      queryParams: ['token', 'api_key'],
      cliFlags: [
        { command: 'redis-cli', flags: ['-a', '--pass'] },
        { command: 'docker', subcommand: 'login', flags: ['-p', '--password'] },
        { command: 'curl', flags: ['-H', '--header', '-u'] },
      ],
    },
    software: [
      {
        id: 'proxy',
        sources: [],
        paths: [
          { path: 'listeners[type=hysteria2].users.*' },
          { path: 'proxies[type=vmess].ws_opts.path' },
          { path: 'proxies[*].uuid' },
          { path: 'sync.s3.secret_key' },
          { path: 'web_ui.password_pbkdf2' },
        ],
        envVars: ['CUSTOM_SHARED_KEY'],
        wholeFiles: ['~/.config/siyuan/cookie.key', '.erlang.cookie'],
      },
    ],
    formats: [],
    notSecret: {
      keys: ['page_token', 'key', 'uuid', 'path', 'token_count'],
      formats: [],
    },
    noSecrets: [],
  };
}

describe('Key Normalization, PathRule, Field & CLI Rules', () => {
  it('normalizes camelCase, acronym boundaries, hyphens, and spaces without touching values', () => {
    assert.equal(normalizeKey('accessAuthCode'), 'access_auth_code');
    assert.equal(normalizeKey('oauthToken'), 'oauth_token');
    assert.equal(normalizeKey('APIKey'), 'api_key');
    assert.equal(normalizeKey('pre-shared key'), 'pre_shared_key');
    assert.equal(normalizeKey('tokenCount'), 'token_count');
  });

  it('matches PathRule with *, [*], and [k=v] regardless of property order in JSON, YAML, and INI', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 1));
    const redactor = createRedactor({
      rules: buildFixtureRules(),
      formats: [],
      vault,
    });

    const yamlInput = [
      'listeners:',
      '  - users:',
      '      alice: short1',
      '      bob: short2',
      '    type: hysteria2',
      '  - type: socks5',
      '    users:',
      '      guest: public1',
      'proxies:',
      '  - type: vmess',
      '    ws-opts:',
      '      path: /ws-secret',
      '    uuid: custom-id',
      '  - type: trojan',
      '    ws-opts:',
      '      path: /normal-ws',
      'sync:',
      '  s3:',
      '    secretKey: s3val',
    ].join('\n');

    const res = redactor.redact(yamlInput);
    assert.ok(!res.text.includes('short1'));
    assert.ok(!res.text.includes('short2'));
    assert.ok(res.text.includes('alice:'));
    assert.ok(res.text.includes('bob:'));
    assert.ok(res.text.includes('public1'));
    assert.ok(!res.text.includes('/ws-secret'));
    assert.ok(res.text.includes('/normal-ws'));
    assert.ok(!res.text.includes('custom-id'));
    assert.ok(!res.text.includes('s3val'));

    // Escaped nested JSON inside JSON preserves outer JSON validity.
    const nestedJson = JSON.stringify({
      addition: JSON.stringify({ sync: { s3: { secretKey: 'innerSecret' } } }),
      tokenCount: '42',
    });
    const nestedRes = redactor.redact(nestedJson);
    assert.ok(!nestedRes.text.includes('innerSecret'));
    assert.ok(nestedRes.text.includes('42'));
    assert.doesNotThrow(() => JSON.parse(nestedRes.text));

    // INI with Qt slash/backslash key normalization.
    const iniInput = 'WebUI\\Password_PBKDF2=myhash\nother=keepme\n';
    const iniRes = redactor.redact(iniInput);
    assert.ok(!iniRes.text.includes('myhash'));
    assert.ok(iniRes.text.includes('WebUI\\Password_PBKDF2='));
  });

  it('applies envSuffixes only to uppercase names and respects notSecret.keys for generic keys', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 2));
    const redactor = createRedactor({
      rules: buildFixtureRules(),
      formats: [],
      vault,
    });

    const text = [
      'MY_SERVICE_TOKEN=tok1',
      'page_token=cursor123',
      'CUSTOM_SHARED_KEY=shared1',
      'obfsPassword=obfs1',
      'key=plainkey',
    ].join('\n');

    const res = redactor.redact(text);
    assert.ok(!res.text.includes('tok1'));
    assert.ok(res.text.includes('cursor123'));
    assert.ok(!res.text.includes('shared1'));
    assert.ok(!res.text.includes('obfs1'));
    assert.ok(res.text.includes('plainkey'));
  });

  it('does not flatten software.keys into global key rules across unrelated documents or assignments', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 22));
    const redactor = createRedactor({
      rules: buildFixtureRules(),
      formats: [],
      vault,
    });

    const jsonOut = JSON.stringify({ other: { userData: 'normalval' } });
    const textOut = 'user_data=normalval';

    const rJson = redactor.redact(jsonOut);
    const rText = redactor.redact(textOut);
    assert.equal(rJson.text, jsonOut);
    assert.equal(rJson.hits.length, 0);
    assert.equal(rText.text, textOut);
    assert.equal(rText.hits.length, 0);
  });

  it('masks command-bound CLI flags and HTTP headers selectively', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 4));
    const redactor = createRedactor({
      rules: buildFixtureRules(),
      formats: [],
      vault,
    });

    const cmd = [
      'redis-cli -h 127.0.0.1 -a redpass',
      'docker login -u alice --password=dockpass',
      'docker ps -p 8080',
      'curl -H "Accept: application/json" -H "Authorization: Bearer bear1" -u bob:curlpw https://x.test',
    ].join('\n');

    const res = redactor.redact(cmd);
    assert.ok(!res.text.includes('redpass'));
    assert.ok(!res.text.includes('dockpass'));
    assert.ok(res.text.includes('8080'));
    assert.ok(res.text.includes('Accept: application/json'));
    assert.ok(!res.text.includes('bear1'));
    assert.ok(res.text.includes('Authorization: Bearer [::redaction__'));
    assert.ok(!res.text.includes('curlpw'));
    assert.ok(res.text.includes('bob:'));
  });

  it('masks whole files matching wholeFiles globs via RedactOptions.filePath', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 5));
    const redactor = createRedactor({
      rules: buildFixtureRules(),
      formats: [],
      vault,
    });

    const cookiePath = join(homedir(), '.config/siyuan/cookie.key');
    const r1 = redactor.redact('rawcookie\n', { filePath: cookiePath });
    assert.ok(!r1.text.includes('rawcookie'));
    assert.match(r1.text, /^\[::redaction__[0-9a-f]{16,}\]\n$/);

    const r2 = redactor.redact('ERLANGCOOKIE', { filePath: '/var/lib/rabbitmq/.erlang.cookie' });
    assert.ok(!r2.text.includes('ERLANGCOOKIE'));

    const r3 = redactor.redact('hello world', { filePath: '/tmp/readme.txt' });
    assert.equal(r3.text, 'hello world');
  });

  it('loads RuleFile YAML and FormatRule JSON from disk', () => {
    const dir = mkdtempSync(join(tmpdir(), 'dsh-redact-load-'));
    try {
      const rulePath = join(dir, 'rules.yaml');
      const fmtPath = join(dir, 'formats.json');
      writeFileSync(
        rulePath,
        'version: 1\ngeneric:\n  keys:\n    - password\nsoftware: []\nformats: []\nnotSecret:\n  keys: []\n  formats: []\nnoSecrets: []\n',
      );
      writeFileSync(
        fmtPath,
        JSON.stringify([{ id: 'f1', pattern: 'tok_[0-9]{8}', source: 'test' }]),
      );
      const loadedRules = loadRuleFile(rulePath);
      const loadedFmts = loadFormatRules(fmtPath);
      assert.equal(loadedRules.version, 1);
      assert.deepEqual(loadedRules.generic.keys, ['password']);
      assert.equal(loadedFmts.length, 1);
      assert.equal(loadedFmts[0].id, 'f1');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

it('redacts a short WARP registration token in Cloudflare config', () => {
  const rules = loadRuleFile(join(import.meta.dirname, '../../rules/redaction-rules.yaml'));
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  const secret = randomBytes(3).toString('hex');
  const filePath = '/workspace/.cloudflare/config.json';
  const source = JSON.stringify({ registrationToken: secret, status: 'ready' });
  const result = redactor.redact(source, { filePath });
  assert.ok(!result.text.includes(secret));
  assert.equal(JSON.parse(result.text).status, 'ready');
  assert.equal(redactor.restore(result.text).value, source);
});

it('keeps npm package names but still checks URL paths after userinfo', () => {
  const rules = loadRuleFile(join(import.meta.dirname, '../../rules/redaction-rules.yaml'));
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  const pkg = `"@scope-${randomBytes(2).toString('hex')}/dsh-session-checkpoint-policy": "1.0.0"`;
  assert.equal(redactor.redact(pkg).text, pkg);
  const pathSecret = randomBytes(16).toString('hex');
  const url = `https://guest@example.org/${pathSecret}`;
  assert.ok(!redactor.redact(url).text.includes(pathSecret));
});

it('redacts Ansible inventory passwords nested under groups and hosts', () => {
  const rules = loadRuleFile(join(import.meta.dirname, '../../rules/redaction-rules.yaml'));
  const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault() });
  const secret = randomBytes(3).toString('hex');
  const inventory = `all:\n  hosts:\n    web:\n      ansible_host: 10.0.0.5\n      ansible_password: ${secret}\n`;
  const out = redactor.redact(inventory, { filePath: '/srv/inventory.yml' }).text;
  assert.ok(!out.includes(secret));
  assert.ok(out.includes('ansible_host: 10.0.0.5'));
});
