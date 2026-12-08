import assert from 'node:assert/strict';
import { randomBytes, randomInt } from 'node:crypto';
import { describe, it } from 'node:test';
import type { FormatRule, RuleFile } from '../../src/contracts.ts';
import { createMemoryVault, createRedactor } from '../../src/engine/index.ts';

function baseRules(): RuleFile {
  return {
    version: 1,
    generic: {
      keys: ['password', 'secret_key', 'api_key'],
      envSuffixes: ['_SECRET'],
      headers: ['authorization'],
      queryParams: ['token', 'password'],
      cliFlags: [{ command: 'redis-cli', flags: ['-a'] }],
    },
    software: [],
    formats: [
      {
        id: 'cloudflared-tunnel-token',
        pattern: '\\beyJhIjoi[A-Za-z0-9+/]+={0,2}',
        validate: 'cloudflared-tunnel-token',
        source: 'test',
      },
      {
        id: 'context-limited',
        pattern: '\\bctx_[0-9a-f]{16}\\b',
        requireContext: ['myservice'],
        source: 'test',
      },
    ],
    notSecret: {
      keys: [],
      formats: [
        { id: 'git-sha1', pattern: '\\b[0-9a-fA-F]{40}\\b' },
      ],
    },
    noSecrets: [],
  };
}

describe('Candidate Splitting, Format Validation, Interval Merge & Propagation', () => {
  it('preserves trailing and middle = on assignments and Base64 while keeping field names intact', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 8));
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault });

    const b64 = 'dGVzdC1zZWNyZXQtdmFsdWU=';
    const eqPass = 'ab=cd=ef';
    const text = `token=${b64} password=${eqPass} normal=connectionPoolTimeout`;
    const res = redactor.redact(text);

    assert.ok(!res.text.includes(b64));
    assert.ok(!res.text.includes(eqPass));
    assert.ok(res.text.includes('token=[::redaction__'));
    assert.ok(res.text.includes('password=[::redaction__'));
    assert.ok(res.text.includes('normal=connectionPoolTimeout'));
  });

  it('masks URL userinfo passwords, credential query params, and secret URL path segments without masking full URLs or normal file paths', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 9));
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault });

    const secretWs = 'k9Xm2pQ7vL4nR8zW';
    const input = [
      `https://alice:uPass1@example.com/${secretWs}/api/v1?token=qTok1&page=2`,
      'ssh://git@github.com/org/repo.git',
      '/home/dev/workspace/src/engine/redact.ts',
    ].join('\n');

    const res = redactor.redact(input);
    assert.ok(!res.text.includes('uPass1'));
    assert.ok(!res.text.includes(secretWs));
    assert.ok(!res.text.includes('qTok1'));
    assert.ok(res.text.includes('https://alice:[::redaction__'));
    assert.ok(res.text.includes('example.com/[::redaction__'));
    assert.ok(res.text.includes('?token=[::redaction__'));
    assert.ok(res.text.includes('ssh://git@github.com/org/repo.git'));
    assert.ok(res.text.includes('/home/dev/workspace/src/engine/redact.ts'));
  });

  it('skips git SHA1, sha256:, npm sha512 integrity, media data URIs, and non-ASCII text while masking UUIDs', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 10));
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault });

    const sha1 = 'e8c3f1a90b7d42c65e91a03f7b4c8d2e6f1a93b0';
    const sha256 = 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const integrity = 'sha512-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
    const media = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk';
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    const rand64 = 'a7f9c2e4b8d10357a9c1e3f5b7d90246a7f9c2e4b8d10357a9c1e3f5b7d90246';

    const input = [
      `commit ${sha1}`,
      `digest ${sha256}`,
      `integrity ${integrity}`,
      `img ${media}`,
      `中文说明文本不应该触发统计检测`,
      `id ${uuid}`,
      `raw ${rand64}`,
    ].join('\n');

    const res = redactor.redact(input);
    assert.ok(res.text.includes(sha1));
    assert.ok(res.text.includes(sha256));
    assert.ok(res.text.includes(integrity));
    assert.ok(res.text.includes(media));
    assert.ok(res.text.includes('中文说明文本不应该触发统计检测'));
    assert.ok(!res.text.includes(uuid));
    assert.ok(res.hits.some((h) => h.ruleId === 'statistical:uuid'));
    assert.ok(!res.text.includes(rand64));
  });

  it('validates cloudflared tunnel token JSON {a, s, t} and FormatRule keywords/allowlist/requireContext', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 11));
    const formats: FormatRule[] = [
      {
        id: 'tok-rule',
        pattern: 'tok=([a-z0-9]{12})',
        secretGroup: 1,
        keywords: ['tok='],
        allowlist: { stopwords: ['example'], regexes: ['^0+$'] },
        source: 'test',
      },
    ];
    const redactor = createRedactor({ rules: baseRules(), formats, vault });

    const validCf = Buffer.from(
      JSON.stringify({
        a: 'acct123',
        s: Buffer.alloc(32, 9).toString('base64'),
        t: '550e8400-e29b-41d4-a716-446655440000',
      }),
    ).toString('base64');

    const invalidCfNotUuid = Buffer.from(
      JSON.stringify({ a: 'acct123', s: 'c2VjcmV0', t: 'not-a-uuid' }),
    ).toString('base64');

    const input = [
      `cf1=${validCf}`,
      `cf2=${invalidCfNotUuid}`,
      'ctx_0123456789abcdef without context',
      'myservice key=ctx_fedcba9876543210',
      'tok=example12345 tok=000000000000 tok=realval98765',
    ].join('\n');

    const formatOnlyRedactor = createRedactor({
      rules: baseRules(),
      formats,
      vault: createMemoryVault(Buffer.alloc(32, 11)),
      statistical: { minLength: 999 },
    });
    const res = formatOnlyRedactor.redact(input);
    assert.ok(!res.text.includes(validCf));
    assert.ok(res.text.includes(invalidCfNotUuid));
    assert.ok(res.hits.some((h) => h.ruleId === 'format:cloudflared-tunnel-token'));
    assert.ok(res.text.includes('ctx_0123456789abcdef'));
    assert.ok(!res.text.includes('ctx_fedcba9876543210'));
    assert.ok(res.text.includes('example12345'));
    assert.ok(res.text.includes('000000000000'));
    assert.ok(!res.text.includes('realval98765'));
  });

  it('propagates known secrets backward within the same output and across calls, skips existing handles, and merges overlapping intervals', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 12));
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault });

    // Backward propagation: bare short value appears before field rule on line 2.
    const first = redactor.redact('Echo: sH0rt!\nConfig: password=sH0rt!');
    assert.ok(!first.text.includes('sH0rt!'));
    const handles = first.text.match(/\[::redaction__[0-9a-f]{16,}\]/g);
    assert.equal(handles?.length, 2);
    assert.equal(handles![0], handles![1]);

    // Forward propagation on subsequent call + non-recursive handle skipping (including under field key).
    const second = redactor.redact(`Again: sH0rt! password=${handles![0]}`);
    assert.ok(!second.text.includes('sH0rt!'));
    const secondHandles = second.text.match(/\[::redaction__[0-9a-f]{16,}\]/g);
    assert.equal(secondHandles?.length, 2);
    assert.equal(secondHandles![0], handles![0]);
    assert.equal(secondHandles![1], handles![0]);

    // Overlapping hits (field + statistical on the same value) merge cleanly into one handle.
    const randVal = 'xK9mP2vL5qR8wZ3n';
    const third = redactor.redact(`{"password": "${randVal}"}`);
    assert.equal(third.hits.length, 1);
    assert.equal(third.hits[0].layer, 'field');
    assert.match(third.text, /^\{"password": "\[::redaction__[0-9a-f]{16,}\]"\}$/);
  });

  it('handles broken JSON fragments, outer wrapper brackets, Base64 with slashes, and object-scoped requireContext', () => {
    const rules = baseRules();
    rules.software.push({
      id: 'siyuan',
      sources: [],
      paths: [{ path: 'api.token' }, { path: 'sync.s3.secret_key' }],
    });
    const vault = createMemoryVault(Buffer.alloc(32, 13));
    const redactor = createRedactor({ rules, formats: [], vault });

    const brokenJson =
      'Error: {"api":{"token":"tok1"},"sync":{"s3":{"secretKey":"s3k1"}}, "tail": "xK9mP2vL5qR8';
    const bRes = redactor.redact(brokenJson);
    assert.ok(!bRes.text.includes('tok1'));
    assert.ok(!bRes.text.includes('s3k1'));
    assert.ok(!bRes.text.includes('xK9mP2vL5qR8'));

    const wrapped = 'vals: (xK9mP2vL5qR8) [aB3d+E7g/H9j==] <./src/a/b.ts>';
    const wRes = redactor.redact(wrapped);
    assert.match(wRes.text, /\(\[::redaction__[0-9a-f]{16,}\]\) \[\[::redaction__[0-9a-f]{16,}\]\] <\.\/src\/a\/b\.ts>/);

    const objCtx = JSON.stringify({
      service: 'myservice',
      credential: 'ctx_0123456789abcdef',
    }, null, 2);
    const oRes = redactor.redact(objCtx);
    assert.ok(!oRes.text.includes('ctx_0123456789abcdef'));
  });

  it('skips template variable placeholders (${ENV}, {{ var }}), syslog pids, and [ipv6]:port literals', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 14));
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault });

    const text = [
      'DB_SECRET=${DB_SECRET} password={{ vault_password }}',
      '{"secretKey": "${S3_SECRET_KEY}"}',
      'klogind[19272]: bind [2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8443',
    ].join('\n');

    const res = redactor.redact(text);
    assert.equal(res.text, text);
    assert.equal(res.hits.length, 0);
  });

  it('skips <UPPER_SNAKE_CASE>, ${VAR}, and {{ var }} placeholders across all detection layers and propagation', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 15));
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault });

    // Seed vault with a word matching a placeholder inner name to ensure known-value propagation also protects placeholders.
    redactor.redact('password=MY_API_KEY');

    const text = [
      'password=<API_KEY>',
      'password="<MY_LONG_PLACEHOLDER_TOKEN>"',
      'password={{ MY_LONG_TEMPLATE_VAR }}',
      'Authorization: Bearer <BEARER_TOKEN>',
      'redis-cli -a <REDIS_PASS>',
      'https://user:<URL_PASS>@example.com/<WS_SECRET>?token=<QUERY_TOK>',
      JSON.stringify({
        apiKey: '<API_KEY>',
        password: '${DB_PASSWORD}',
        secretKey: '{{ vault_secret }}',
        note: '<VERY_LONG_STATISTICAL_PLACEHOLDER_NAME>',
      }),
      'bare=<MY_API_KEY>',
    ].join('\n');

    const res = redactor.redact(text);
    assert.equal(res.text, text);
    assert.equal(res.hits.length, 0);
  });

  it('masks bounded UUIDs in paths and URLs, IPv6 URL authorities, unclosed quotes, and full known-value spans on partial overlap', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 16));
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault });

    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    const embeddedNotUuid = '000000000-0000-0000-0000-0000000000000';
    const media = `data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk`;

    const input = [
      `/mnt/tmp/${uuid}/log.txt`,
      `https://[::1]/?password=ipv6pw`,
      `https://alice:uPass1@[2001:db8::1]:8443/k9Xm2pQ7vL4nR8zW/${uuid}.json?token=qTok1`,
      `[https://example.com/?password=bracketpw]`,
      `notuuid=${embeddedNotUuid}`,
      media,
    ].join('\n');

    const res = redactor.redact(input);
    assert.ok(!res.text.includes(uuid));
    assert.ok(res.text.includes('/mnt/tmp/[::redaction__'));
    assert.ok(res.text.includes('/log.txt'));
    assert.ok(!res.text.includes('ipv6pw'));
    assert.ok(res.text.includes('https://[::1]/?password=[::redaction__'));
    assert.ok(!res.text.includes('uPass1'));
    assert.ok(!res.text.includes('k9Xm2pQ7vL4nR8zW'));
    assert.ok(!res.text.includes('qTok1'));
    assert.ok(!res.text.includes('bracketpw'));
    assert.ok(res.text.includes('[https://example.com/?password=[::redaction__'));
    assert.ok(res.text.includes(embeddedNotUuid));
    assert.ok(res.text.includes(media));

    // Unclosed quotes in assignments extend to EOL instead of aborting on the opening quote.
    const unclosedEof = redactor.redact('Error: password="shortSecret');
    assert.ok(!unclosedEof.text.includes('shortSecret'));
    assert.match(unclosedEof.text, /^Error: password="\[::redaction__[0-9a-f]{16,}\]$/);

    const unclosedLine = redactor.redact("password='shortSecret\nnext=keepme");
    assert.ok(!unclosedLine.text.includes('shortSecret'));
    assert.ok(unclosedLine.text.includes('\nnext=keepme'));

    // Known-value full span participates in union even when statistical hits only the suffix.
    const prefixed = 'prefix=xK9mP2vL5qR8wZ3n';
    const learned = redactor.redact(`password=${prefixed}`);
    const learnedHandle = learned.text.match(/\[::redaction__[0-9a-f]{16,}\]/)?.[0];
    assert.ok(learnedHandle);

    const bareAgain = redactor.redact(`Echo: ${prefixed}`);
    assert.ok(!bareAgain.text.includes('prefix='));
    assert.ok(!bareAgain.text.includes('xK9mP2vL5qR8wZ3n'));
    assert.equal(bareAgain.text, `Echo: ${learnedHandle}`);

    // Values shorter than 4 chars are masked under field rules but do not propagate bare.
    const shortLearned = redactor.redact('password=abc\nEcho: abc');
    assert.match(shortLearned.text, /^password=\[::redaction__[0-9a-f]{16,}\]\nEcho: abc$/);
  });

  it('redacts whole ResultParts as one unit across texts and structured values while preserving non-string types', () => {
    const rules = baseRules();
    rules.software.push({
      id: 'hysteria2',
      sources: [],
      paths: [{ path: 'auth.userpass.*' }],
      wholeFiles: ['*/secret.key'],
    });
    const vault = createMemoryVault(Buffer.alloc(32, 17));
    const redactor = createRedactor({ rules, formats: [], vault });

    // Cross-block text propagation (bare short value first, field rule second).
    const crossTexts = redactor.redactResult({
      texts: ['Echo: sH0rt1', 'Config: password=sH0rt1'],
      values: [],
    });
    assert.ok(!crossTexts.parts.texts[0].includes('sH0rt1'));
    assert.ok(!crossTexts.parts.texts[1].includes('sH0rt1'));
    assert.equal(
      crossTexts.parts.texts[0].replace('Echo: ', ''),
      crossTexts.parts.texts[1].replace('Config: password=', ''),
    );

    // Structured value PathRule + field rule (including short non-placeholder value 'none') -> propagates to texts, preserves non-strings.
    const structuredRes = redactor.redactResult({
      texts: ['Leaked: userpass1 and short_v2', 'also ctx_0123456789abcdef'],
      values: [
        {
          count: 42,
          active: true,
          extra: null,
          auth: { userpass: { alice: 'userpass1' } },
          nested: [{ apiKey: 'none', password: 'short_v2' }],
          scoped: { service: 'myservice', credential: 'ctx_0123456789abcdef' },
        },
      ],
    });
    const outVal = structuredRes.parts.values[0] as Record<string, unknown>;
    assert.equal(outVal.count, 42);
    assert.equal(outVal.active, true);
    assert.equal(outVal.extra, null);
    assert.ok(!JSON.stringify(outVal).includes('userpass1'));
    assert.ok(!JSON.stringify(outVal).includes('short_v2'));
    assert.ok(!JSON.stringify(outVal).includes('"none"'));
    assert.ok(!JSON.stringify(outVal).includes('ctx_0123456789abcdef'));
    assert.ok(!structuredRes.parts.texts[0].includes('userpass1'));
    assert.ok(!structuredRes.parts.texts[0].includes('short_v2'));
    assert.ok(!structuredRes.parts.texts[1].includes('ctx_0123456789abcdef'));

    // Whole-file option applies to texts in redactResult.
    const wfRes = redactor.redactResult(
      { texts: ['whole_file_secret\n'], values: [{ note: 'whole_file_secret' }] },
      { filePath: '/etc/app/secret.key' },
    );
    assert.match(wfRes.parts.texts[0], /^\[::redaction__[0-9a-f]{16,}\]\n$/);
    assert.match((wfRes.parts.values[0] as { note: string }).note, /^\[::redaction__[0-9a-f]{16,}\]$/);
  });
});
for (const encoding of ['JSON escape', 'YAML fold', 'quoted RHS'] as const) {
  it(`propagates the semantic value across calls: ${encoding}`, () => {
    const left = `p${randomBytes(2).toString('hex')}`;
    const right = randomBytes(2).toString('hex');
    const value = encoding === 'YAML fold' ? `${left} ${right}` : `${left}${right}`;
    let source: string;
    if (encoding === 'JSON escape') source = `{"password":"\\u0070${left.slice(1)}${right}"}`;
    else if (encoding === 'YAML fold') source = `password: >-\n  ${left}\n  ${right}\n`;
    else source = `log password="${left}\\${right}"`;
    const vault = createMemoryVault();
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault });
    const first = redactor.redact(source);
    assert.notEqual(first.text, source);
    assert.equal(redactor.restore(first.text).value, source);
    assert.ok(![...vault.values()].includes(value), 'learning an alias must not store it as source');
    const second = redactor.redact(value);
    assert.notEqual(second.text, value);
    assert.equal(redactor.restore(second.text).value, value);
  });
}

it('masks complete sensitive shell expansions with default values but preserves a pure reference', () => {
  const ref = '${VAR}';
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  assert.equal(redactor.redact(`password=${ref}`).text, `password=${ref}`);
  for (const op of [':-', ':=']) {
    const fallback = randomBytes(2).toString('hex');
    const source = `password=\${VAR${op}${fallback}}`;
    const result = redactor.redact(source);
    assert.ok(!result.text.includes(fallback));
    assert.ok(!result.text.includes('VAR'), 'replace the entire expansion');
    assert.equal(redactor.restore(result.text).value, source);
  }
});

it('projects a JSON clone without losing an own __proto__ property', () => {
  const secret = randomBytes(3).toString('hex');
  const payload = { password: secret, ['__proto__']: { label: 'keep' } };
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const result = redactor.redactResult({ texts: [], values: [payload] });
  const next = result.parts.values[0] as typeof payload;
  assert.notEqual(next.password, secret);
  assert.ok(Object.hasOwn(next, '__proto__'));
  assert.deepEqual(next['__proto__'], payload['__proto__']);
});

it('redacts numeric credential leaves but leaves booleans alone', () => {
  const password = randomInt(100000, 999999);
  const payload = { password, secret_key: true, enabled: true };
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const result = redactor.redactResult({ texts: ['enabled: true'], values: [payload] });
  const next = result.parts.values[0] as { password: string; secret_key: boolean; enabled: boolean };
  assert.equal(redactor.restore(next.password).value, String(password));
  assert.equal(next.secret_key, true);
  assert.equal(next.enabled, true);
  assert.equal(result.parts.texts[0], 'enabled: true');
});

it('treats a later numeric leaf equal to a known credential as sensitive', () => {
  const password = randomInt(100000, 999999);
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  redactor.redactResult({ texts: [], values: [{ password }] });
  const later = redactor.redactResult({ texts: [], values: [{ label: password }] });
  assert.equal(later.changedScalarType, true);
  assert.notEqual((later.parts.values[0] as { label: unknown }).label, password);
});
