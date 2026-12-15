import assert from 'node:assert/strict';
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';
import type { FormatRule, RuleFile } from '../../src/contracts.ts';
import { createMemoryVault, createRedactor, loadFormatRules, loadRuleFile } from '../../src/engine/index.ts';

function agePayload(length: number): string {
  return Array.from(randomBytes(length), b => 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L'[b % 32]).join('');
}

it('keeps age recipients visible next to complete identities with default statistical detection', () => {
  const redactor = createRedactor({
    rules: loadRuleFile('rules/redaction-rules.yaml'),
    formats: loadFormatRules('rules/gitleaks.generated.json'),
    vault: createMemoryVault(),
  });
  const classic = `age1${agePayload(58).toLowerCase()}`;
  const pq = `age1pq1${agePayload(1952).toLowerCase()}`;
  const identity = `AGE-SECRET-KEY-PQ-1${agePayload(109)}`;
  const result = redactor.redact(`${classic} ${identity} ${pq}`);
  assert.deepEqual(result.hits.map(h => [h.start, h.end]), [[classic.length + 1, classic.length + 1 + identity.length]]);
  assert.ok(result.text === `${classic} ${redactor.redact(identity).text} ${pq}`);
});

it('masks whole age identities without masking recipients or a bare PQ prefix', () => {
  const redactor = createRedactor({
    rules: loadRuleFile('rules/redaction-rules.yaml'),
    formats: loadFormatRules('rules/gitleaks.generated.json'),
    vault: createMemoryVault(),
    statistical: { minLength: Number.MAX_SAFE_INTEGER },
  });

  const prefix = 'AGE-SECRET-KEY-PQ-1';
  const visible = `age1${agePayload(58).toLowerCase()} age1pq1${agePayload(1900).toLowerCase()} ${prefix}`;
  for (const identity of [`AGE-SECRET-KEY-1${agePayload(58)}`, ...[32, 58, 109, 160, 256].map(n => prefix + agePayload(n))]) {
    const result = redactor.redact(`${visible}\n"${identity}"`);
    assert.deepEqual(result.hits.map(h => [h.start, h.end]), [[visible.length + 2, visible.length + 2 + identity.length]]);
    const masked = redactor.redact(identity).text;
    assert.match(masked, /^\[::redaction__[a-f0-9]{16,}\]$/);
    assert.ok(result.text === `${visible}\n"${masked}"`);
  }
});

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

it('masks password fields in YAML and JSON fragments with line or host prefixes', () => {
  const value = 'hunter2';
  const inputs = [
    ['rg YAML', `config/app.yaml:12:  password: ${value}\nconfig/app.yaml:13:  user: app\n`],
    ['rg JSON', `conf.json:4:    "password": "${value}",\n`],
    ['host and port', `db.internal:5432:\n  user: app\n  password: ${value}\n`],
    ['grep -n', `app.yaml:7:  password: ${value}\n`],
  ] as const;
  for (const [label, text] of inputs) {
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
    const result = redactor.redact(text);
    assert.ok(!result.text.includes(value), label);
    assert.deepEqual(result.hits.map((hit) => hit.layer), ['field'], label);
  }
});

it('masks only field values in grep and rg output with location prefixes', () => {
  const value = 'hunter2';
  const inputs = [
    ['grep -n', `app.yaml:7:password: ${value}\napp.yaml:8:user: app\n`],
    ['rg --column', `config/app.yaml:12:1:password: ${value}`],
    ['grep context', `app.yaml-7-password: ${value}`],
    ['JSON fragment', `config/应用.json:4:"password": "${value}",\r\n`],
    ['TOML assignment', `config/app.toml:5:password = ${value}`],
    ['env suffix', `.env:3:SERVICE_SECRET=${value}`],
    ['mixed output', `rg: another file is missing\n--\n\napp.yaml-8-password: ${value}\nfinished\n`],
  ] as const;
  for (const [label, text] of inputs) {
    const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
    const result = redactor.redact(text);
    const start = text.indexOf(value);
    assert.ok(!result.text.includes(value), label);
    assert.deepEqual(result.hits.map(({ layer, start, end }) => ({ layer, start, end })), [
      { layer: 'field', start, end: start + value.length },
    ], label);
    assert.equal(redactor.restore(result.text).value, text, label);
  }
});

it('masks grep fields with only a line number or a line and column number', () => {
  const value = 'hunter2';
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  for (const prefix of ['7:', '7:1:']) {
    const text = `${prefix}password: ${value}`;
    const result = redactor.redact(text);
    const start = text.indexOf(value);
    assert.deepEqual(result.hits.map(({ layer, start, end }) => ({ layer, start, end })), [
      { layer: 'field', start, end: start + value.length },
    ], prefix);
    assert.equal(redactor.restore(result.text).value, text);
  }
});

it('preserves CRLF after an unquoted grep field value', () => {
  const value = 'hunter2';
  const text = `app.yaml:7:password: ${value}\r\napp.yaml:8:user: app\r\n`;
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const result = redactor.redact(text);
  const start = text.indexOf(value);
  assert.deepEqual(result.hits.map(({ layer, start, end }) => ({ layer, start, end })), [
    { layer: 'field', start, end: start + value.length },
  ]);
  assert.ok(result.text.endsWith('\r\napp.yaml:8:user: app\r\n'));
  assert.equal(redactor.restore(result.text).value, text);
});

it('does not find fields in harmless grep matches or ordinary logs', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  for (const text of [
    'app.yaml:7:user: app',
    '12:30:45 INFO started',
    '12:30:45 user: app',
  ]) {
    assert.deepEqual(redactor.redact(text).hits, []);
  }
});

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

  it('skips git SHA1, sha256:, npm sha512 integrity, media data URIs, and non-ASCII text and preserves an ordinary UUID', () => {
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
    assert.ok(res.text.includes(uuid));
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

  it('masks UUIDs in URLs and propagates them to paths, handles IPv6 URL authorities, unclosed quotes, and full known-value spans on partial overlap', () => {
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

it('masks only the fallback of a sensitive shell assignment', () => {
  const ref = '${VAR}';
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  assert.equal(redactor.redact(`password=${ref}`).text, `password=${ref}`);
  for (const op of [':-', ':=']) {
    const fallback = randomBytes(2).toString('hex') + ';' + randomBytes(1).toString('hex');
    const source = `password=\${VAR${op}${fallback}}`;
    const result = redactor.redact(source);
    assert.ok(!result.text.includes(fallback));
    assert.ok(result.text.startsWith(`password=\${VAR${op}`));
    assert.ok(result.text.endsWith('}'));
    assert.deepEqual(result.hits.map(({ start, end }) => source.slice(start, end)), [fallback]);
    assert.equal(redactor.restore(result.text).value, source);
  }
});

it('preserves versioned model names and routes in logs and structured values', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  for (const name of ['lead/impl-v011', 'root/fix-round3', 'lead/research-review']) {
    const source = `Assigned helper ${name}`;
    assert.equal(redactor.redact(source).text, source);
  }
  for (const model of ['gpt-6.2-astra', 'claude-opus-5-5', 'gemini-4-hydrogen', 'deepseek-v4.1-flash']) {
    const route = `klaude-openai/${model}`;
    for (const source of [`Selected model ${model}`, `route=${route}`, JSON.stringify({ model: route })]) {
      assert.equal(redactor.redact(source).text, source);
    }
  }
});

it('keeps GitHub commit references without skipping hexadecimal values elsewhere', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const shortSha = randomBytes(20).toString('hex').slice(0, -1);
  const url = `https://github.com/MetaCubeX/mihomo/blob/${shortSha}/config/config.go#L414`;
  assert.equal(redactor.redact(url).text, url);
  assert.ok(!redactor.redact(`https://edge.example.test/blob/${shortSha}/config`).text.includes(shortSha));
});

it('masks UUIDs in URL path, userinfo and credential query parameters', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  for (const makeUrl of [
    (uuid: string) => `https://edge.example.test/sub/${uuid}`,
    (uuid: string) => `https://user:${uuid}@edge.example.test/`,
    (uuid: string) => `https://edge.example.test/feed?token=${uuid}`,
  ]) {
    const uuid = randomUUID();
    const source = makeUrl(uuid);
    const result = redactor.redact(source);
    assert.ok(!result.text.includes(uuid));
    assert.equal(redactor.restore(result.text).value, source);
  }
});

it('masks a version-shaped credential with a nonlexical chunk', () => {
  const suffix = randomBytes(12).toString('hex').replace(/[0-9]/g, (n) => 'qzxjvwkbfh'[Number(n)]);
  const secret = `cloud-router/worker-delta-5.1-${suffix}`;
  const source = `Error: rejected entry ${secret}`;
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const result = redactor.redact(source);
  assert.deepEqual(result.hits.map(({ start, end }) => source.slice(start, end)), [secret]);
  assert.equal(redactor.restore(result.text).value, source);
});

it('preserves indexed shell references and empty defaults in snippets', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  for (const source of [
    'repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"',
    'if [[ -z "${SOPS_AGE_KEY_FILE:-}" ]]; then',
    'password="${SOPS_AGE_KEY_FILE:-}"',
  ]) {
    assert.equal(redactor.redact(source).text, source);
  }
});

it('scores a random shell fallback without treating expansion syntax as secret', () => {
  const fallback = randomBytes(32).toString('hex');
  const reference = '${SOPS_AGE_KEY_FILE:-' + fallback + '}';
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  for (const source of [`echo "${reference}"`, JSON.stringify({ arg: reference })]) {
    const result = redactor.redact(source);
    assert.deepEqual(result.hits.map(({ start, end }) => source.slice(start, end)), [fallback]);
    assert.equal(redactor.restore(result.text).value, source);
  }
  const result = redactor.redactResult({ texts: [], values: [{ arg: reference }] });
  const { arg } = result.parts.values[0] as { arg: string };
  assert.ok(!arg.includes(fallback));
  assert.ok(arg.startsWith('${SOPS_AGE_KEY_FILE:-') && arg.endsWith('}'));
  assert.equal(redactor.restore(arg).value, reference);
});

it('masks exact restored values in every result part and later in only the same session', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const sessionId = 'restoring-session';
  const lowEntropy = 'mode';
  const revision = 'v2.0.1';
  const bare = randomUUID();
  const short = 't_' + randomBytes(2).toString('hex');
  const keep = `${revision} <API_KEY> ${'${VARIABLE}'} {{ var }} x`;
  const parts = { texts: [`${lowEntropy}: ${keep}`, `cached ${bare}`], values: [{ msg: short, keep }] };
  const res = redactor.redactResult(parts, {
    sessionId, restoredValues: [lowEntropy, bare, short, ' ', '    ', 'x', revision, '<API_KEY>', '${VARIABLE}', '{{ var }}'],
  });
  const combined = JSON.stringify(res.parts);
  for (const original of [lowEntropy, bare, short]) assert.ok(!combined.includes(original));
  assert.ok(combined.includes(keep));
  const echo = `current ${lowEntropy} ${bare} ${short}`;
  assert.equal(redactor.redact(echo, { sessionId: 'other-session' }).text, echo);
  const same = redactor.redact(echo, { sessionId });
  for (const original of [lowEntropy, bare, short]) assert.ok(!same.text.includes(original));
  assert.equal(redactor.restore(same.text).value, echo);
});

it('releases only the specified session and leaves already-issued handles restorable', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const a = 'p_' + randomBytes(2).toString('hex');
  const b = 'q_' + randomBytes(2).toString('hex');
  const srcA = `cached ${a}`;
  const srcB = `cached ${b}`;
  const maskedA = redactor.redact(srcA, { sessionId: 'A', restoredValues: [a] });
  const maskedB = redactor.redact(srcB, { sessionId: 'B', restoredValues: [b] });
  assert.notEqual(maskedA.text, srcA);
  redactor.releaseSession('A');
  assert.equal(redactor.redact(srcA, { sessionId: 'A' }).text, srcA);
  assert.notEqual(redactor.redact(srcB, { sessionId: 'B' }).text, srcB);
  assert.equal(redactor.restore(maskedA.text).value, srcA);
  assert.equal(redactor.restore(maskedB.text).value, srcB);
});

it('masks origin-form HTTP request targets but does not treat local paths as requests', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const unrelated = randomUUID();
  const uuid = randomUUID();
  const password = 't_' + randomBytes(2).toString('hex');
  const local = `local /sub/${unrelated}`;
  const target = `"GET /sub/${uuid}?sort=latest&token=${password}&unused=<PLACEHOLDER> HTTP/2.0"`;
  assert.equal(redactor.redact(local).text, local);
  // Nginx JSON log_format writes $request as a plain string value without inner quotes.
  const jsonRequest = JSON.stringify({ request: target.slice(1, -1), status: 200 });
  for (const source of [`127.0.0.1 - - ${target} 200 31`, JSON.stringify({ line: target }), jsonRequest]) {
    const fresh = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
    const result = fresh.redact(source);
    assert.deepEqual(new Set(result.hits.map(h => source.slice(h.start, h.end))), new Set([uuid, password]));
    assert.ok(result.text.includes('sort=latest') && result.text.includes('unused=<PLACEHOLDER>'));
    assert.equal(fresh.restore(result.text).value, source);
  }
});

it('contains short learned values to their session and ignores learned common words', () => {
  const vault = createMemoryVault();
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault });
  const short = 'p_' + randomBytes(2).toString('hex');
  const a = { sessionId: 'alpha' };
  const b = { sessionId: 'beta' };
  const learn = JSON.stringify({ password: short, apiKey: 'changeme', secretKey: 'mode' });
  const first = redactor.redact(learn, a);
  assert.deepEqual(first.hits.map(({ start, end }) => learn.slice(start, end)), [short, 'changeme', 'mode']);
  const version = 'v2.9.3';
  const versionField = JSON.stringify({ password: version });
  assert.notEqual(redactor.redact(versionField, a).text, versionField);
  const words = `switch mode, then changeme to ${version}`;
  assert.equal(redactor.redact(words, a).text, words);
  assert.equal(redactor.redact(words, b).text, words);
  const echo = `cached ${short}`;
  assert.equal(redactor.redact(echo, b).text, echo);
  const known = redactor.redact(echo, a);
  assert.ok(!known.text.includes(short));
  assert.equal(redactor.restore(known.text).value, echo);
});

it('propagates a strong global vault entry but not handles or placeholders', () => {
  const vault = createMemoryVault();
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault });
  const secret = randomBytes(32).toString('hex');
  const id = vault.put(secret);
  const original = redactor.redact(secret).text;
  const prefix = original.slice(0, -(id.length + 1));
  const markers = [prefix, original, '<API_KEY>', '<UPPER_SNAKE_CASE>', '${API_KEY}', '{{ var }}'];
  const contaminated = 'Sample mode ' + markers.join(' ');
  for (const marker of [...markers, 'mode', contaminated]) vault.put(marker);

  for (const sessionId of ['alpha', 'beta']) {
    const value = `/var/cache/${secret}/output.log`;
    const result = redactor.redact(value, { sessionId });
    assert.deepEqual(result.hits.map(({ layer }) => layer), ['known']);
    assert.equal(redactor.restore(result.text).value, value);
    assert.equal(redactor.redact(contaminated, { sessionId }).text, contaminated);
  }
});

it('does not store an already-visible handle or bare handle prefix as a field value', () => {
  const vault = createMemoryVault();
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault });
  const secret = randomBytes(32).toString('hex');
  const handle = redactor.redact(secret).text;
  const prefix = handle.slice(0, -(vault.put(secret).length + 1));
  const source = JSON.stringify({ password: handle, secret_key: prefix });
  assert.equal(redactor.redact(source).text, source);
  assert.deepEqual([...vault.values()], [secret]);
});

it('preserves an existing handle while redacting the rest of a whole-file result', () => {
  const rules = baseRules();
  const filePath = '/tmp/test-cookie.key';
  rules.software.push({ id: 'test-cookie', sources: [], paths: [], wholeFiles: [filePath] });
  const vault = createMemoryVault();
  const redactor = createRedactor({ rules, formats: [], vault });
  const older = randomBytes(32).toString('hex');
  const handle = redactor.redact(older).text;
  const newer = randomBytes(2).toString('hex');
  const source = `${handle}\n${newer}`;
  const result = redactor.redact(source, { filePath });
  assert.ok(result.text.startsWith(`${handle}\n`));
  assert.deepEqual([...vault.values()], [older, newer]);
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

it('keeps known-value propagation out of digest contexts and content-addressed object paths', () => {
  const rules = baseRules();
  rules.notSecret.formats.push({ id: 'test-sha256-digest', pattern: 'sha256:[0-9a-f]{16,}' });
  const vault = createMemoryVault();
  const redactor = createRedactor({ rules, formats: [], vault });

  // A hex digest an earlier session already stored: propagation must not split a digest.
  const digest = randomBytes(32).toString('hex');
  vault.put(digest);

  const contexts = [
    `/home/u/.dsh/attachments/v1/objects/${digest.slice(0, 2)}/${digest}`,
    `image sha256:${digest} stored`,
    `manifest @sha256:${digest} verified`,
  ];
  for (const [index, value] of contexts.entries()) {
    const res = redactor.redact(value, { sessionId: `digest-${index}` });
    assert.equal(res.text, value, `digest context ${index} must stay verbatim`);
    assert.deepEqual(res.hits, [], `digest context ${index} must not be masked`);
  }

  // Only a digest-shaped leaf name is exempt; an ordinary path segment still propagates.
  const inner = redactor.redact(`/var/cache/${digest}/output.log`, { sessionId: 'digest-inner' });
  assert.equal(inner.hits.length, 1);
  assert.ok(!inner.text.includes(digest));
  assert.equal(redactor.restore(inner.text).value, `/var/cache/${digest}/output.log`);
});

it('never rewrites attachment references inside structured results', () => {
  const vault = createMemoryVault();
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault });
  const digest = randomBytes(32).toString('hex');
  const fileDigest = randomBytes(32).toString('hex');
  vault.put(digest);
  vault.put(fileDigest);

  const payload = {
    path: `/home/u/.dsh/attachments/v1/objects/${digest.slice(0, 2)}/${digest}`,
    image: {
      attachmentId: `sha256:${digest}`,
      mediaType: 'image/png',
      bytes: 8,
      width: 2,
      height: 2,
    },
    file: { attachmentId: `sha256:${fileDigest}`, name: 'notes.md', bytes: 8 },
    content: [
      { type: 'image', attachment: { attachmentId: `sha256:${digest}`, mediaType: 'image/png' } },
      { type: 'file', attachment: { attachmentId: `sha256:${fileDigest}`, name: 'notes.md', bytes: 8 } },
    ],
  };

  const res = redactor.redactResult({ texts: [], values: [payload] }, { sessionId: 'att-refs' });
  assert.deepEqual(res.parts.values[0], payload);
  assert.deepEqual(res.hits, []);

  // The same digest is still masked outside content-addressed contexts.
  const elsewhere = redactor.redact(`token=${digest}`, { sessionId: 'att-elsewhere' });
  assert.ok(!elsewhere.text.includes(digest));
});

it('masks sensitive sibling fields inside an attachment object while keeping verified ref fields intact', () => {
  const vault = createMemoryVault();
  const rules = baseRules();
  rules.generic.keys.push('token');
  const redactor = createRedactor({ rules, formats: [], vault });
  const digest = randomBytes(32).toString('hex');
  vault.put(digest);

  // Teach the session a numeric secret matching `bytes` to verify verified metadata stays untouched.
  redactor.redactResult({ texts: [], values: [{ password: 4096 }] }, { sessionId: 'att-sibling' });

  const shortPassword = randomBytes(4).toString('hex');
  const tokenSecret = randomBytes(12).toString('base64url');
  const urlPassword = randomBytes(8).toString('hex');
  const nonShaId = `att_${randomBytes(12).toString('base64url')}`;
  vault.put(nonShaId);

  const payload = {
    attachment: {
      attachmentId: `sha256:${digest}`,
      mediaType: 'image/png',
      bytes: 4096,
      width: 128,
      height: 64,
      password: shortPassword,
      token: tokenSecret,
      url: `https://svc:${urlPassword}@files.example.com/item`,
      nested: { password: shortPassword },
    },
    nonHostRef: {
      attachmentId: nonShaId,
      password: shortPassword,
    },
  };

  const res = redactor.redactResult({ texts: [], values: [payload] }, { sessionId: 'att-sibling' });
  const out = res.parts.values[0] as typeof payload;
  assert.equal(out.attachment.attachmentId, `sha256:${digest}`);
  assert.equal(out.attachment.mediaType, 'image/png');
  assert.equal(out.attachment.bytes, 4096);
  assert.equal(out.attachment.width, 128);
  assert.equal(out.attachment.height, 64);
  assert.notEqual(out.attachment.password, shortPassword);
  assert.equal(redactor.restore(out.attachment.password).value, shortPassword);
  assert.notEqual(out.attachment.token, tokenSecret);
  assert.equal(redactor.restore(out.attachment.token).value, tokenSecret);
  assert.ok(!out.attachment.url.includes(urlPassword));
  assert.equal(redactor.restore(out.attachment.url).value, payload.attachment.url);
  assert.notEqual(out.attachment.nested.password, shortPassword);
  assert.notEqual(out.nonHostRef.attachmentId, nonShaId);
  assert.notEqual(out.nonHostRef.password, shortPassword);
});

it('keeps a masked interval inside escaped quoting instead of swallowing the quotes', () => {
  const vault = createMemoryVault();
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault });
  const secret = randomBytes(12).toString('base64url');

  // Shell/log text where the value sits inside \\"...\\": the escaping is syntax, not the value.
  const shellEscaped = `Error: token=\\"${secret}\\"; retry`;
  const shell = redactor.redact(shellEscaped, { sessionId: 'quote-shell' });
  assert.ok(!shell.text.includes(secret), 'the value must be masked');
  assert.equal(shell.hits.length, 1, 'exactly one interval');
  assert.equal(shell.hits[0]!.start, shellEscaped.indexOf(secret), 'interval must start at the value');
  assert.equal(shell.hits[0]!.end, shellEscaped.indexOf(secret) + secret.length, 'interval must end at the value');
  assert.ok(shell.text.startsWith('Error: token=\\"['), 'the opening quote stays out of the interval');
  assert.ok(shell.text.endsWith(']\\"; retry'), 'the closing quote and separator stay out of the interval');
  assert.equal(redactor.restore(shell.text).value, shellEscaped, 'restore must be exact');

  const bareEscaped = `say \\"${secret}\\" done`;
  const bare = redactor.redact(bareEscaped, { sessionId: 'quote-bare' });
  assert.equal(bare.hits.length, 1);
  assert.equal(bare.hits[0]!.start, bareEscaped.indexOf(secret));
  assert.equal(bare.hits[0]!.end, bareEscaped.indexOf(secret) + secret.length);
  assert.ok(bare.text.startsWith('say \\"['), 'the opening quote stays out of the interval');
  assert.ok(bare.text.endsWith(']\\" done'), 'no dangling escape is left inside the handle');
  assert.equal(redactor.restore(bare.text).value, bareEscaped);

  // An escape that belongs to the value stays inside the raw scalar; the closing quote does not.
  const tailEscaped = `token=${secret}\\"abc\\"; echo`;
  const tail = redactor.redact(tailEscaped, { sessionId: 'quote-tail' });
  assert.ok(!tail.text.includes(secret));
  assert.equal(tail.hits[0]!.start, tailEscaped.indexOf(secret));
  assert.ok(tail.text.endsWith('\\"; echo'), 'the closing quote and separator stay out of the interval');
  assert.equal(redactor.restore(tail.text).value, tailEscaped);
});

it('projects decoded format hits and half-open escaped runs inside fragmented JSON leaves', () => {
  const rules = baseRules();
  const suffix = randomBytes(6).toString('hex');
  const escapedSecret = `\\u0066mt_${suffix}`;
  const redactor = createRedactor({
    rules,
    formats: [{ id: 'test-escaped-fmt', pattern: 'fmt_[0-9a-f]{12}', source: 'test' }],
    vault: createMemoryVault(),
  });

  for (const input of [
    `{"msg":"\\"a\\"${escapedSecret}"}`,
    `{"msg":"a: ${escapedSecret}"}`,
  ]) {
    const res = redactor.redact(input, { sessionId: 'escaped-fmt' });
    assert.ok(!res.text.includes(suffix), `format secret must be masked in ${input}`);
    assert.ok(!res.text.includes('u0066'), `escape prefix must not leak in ${input}`);
    assert.ok(res.hits.some((h) => h.layer === 'format' && h.ruleId === 'format:test-escaped-fmt'));
    assert.equal(redactor.restore(res.text).value, input);
  }

  // A statistical run ending in a multi-character escape (\u0041) must map half-open
  // to the end of the escape sequence rather than truncating inside `\u0041`.
  const body = 'xK9mP2qR7vL4wN8z';
  const statInput = `{"val":"\\"a\\"${body}\\u0041"}`;
  const statRes = redactor.redact(statInput, { sessionId: 'escaped-run-tail' });
  assert.ok(!statRes.text.includes(body));
  assert.ok(!statRes.text.includes('u0041'), 'trailing \\u0041 must be included in the masked interval');
  assert.ok(statRes.text.endsWith(']"}'));
  assert.equal(statRes.hits.length, 1);
  assert.equal(statRes.hits[0]!.end, statInput.lastIndexOf('"'));
  assert.equal(redactor.restore(statRes.text).value, statInput);
});

it('excludes an escape backslash before a closing quote from the trailing segment of a URL', () => {
  const redactor = createRedactor({ rules: baseRules(), formats: [], vault: createMemoryVault() });
  const secret = randomUUID();
  const command = `bash -c "curl \\"https://example.com/${secret}\\""`;
  const res = redactor.redact(command, { sessionId: 'url-escaped-quote' });

  assert.equal(res.hits.length, 1);
  assert.equal(res.hits[0]!.start, command.indexOf(secret));
  assert.equal(res.hits[0]!.end, command.indexOf(secret) + secret.length);
  assert.equal(command.slice(res.hits[0]!.start, res.hits[0]!.end), secret);
  assert.ok(res.text.endsWith('\\""'));
  assert.equal(redactor.restore(res.text).value, command);

  const queryCommand = `bash -c "curl \\"https://example.com/item?token=${secret}\\""`;
  const qRes = redactor.redact(queryCommand, { sessionId: 'url-escaped-quote-query' });
  assert.equal(qRes.hits.length, 1);
  assert.equal(queryCommand.slice(qRes.hits[0]!.start, qRes.hits[0]!.end), secret);
  assert.ok(qRes.text.endsWith('\\""'));
  assert.equal(redactor.restore(qRes.text).value, queryCommand);
});
