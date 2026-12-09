import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { HANDLE_PATTERN } from '../../src/contracts.ts';
import type { RuleFile } from '../../src/contracts.ts';
import {
  createFileVault,
  createMemoryVault,
  createRedactor,
} from '../../src/engine/index.ts';

const EMPTY_RULES: RuleFile = {
  version: 1,
  generic: {
    keys: ['password'],
    envSuffixes: [],
    headers: [],
    queryParams: ['password'],
    cliFlags: [],
  },
  software: [],
  formats: [],
  notSecret: { keys: [], formats: [] },
  noSecrets: [],
};

describe('Vault & Restore', () => {
  it('reports only values from complete known handles that were actually substituted', () => {
    const redactor = createRedactor({ rules: EMPTY_RULES, formats: [], vault: createMemoryVault() });
    const low = 'mode';
    const short = 't_' + randomBytes(2).toString('hex');
    const seed = (secret: string) => {
      const output = redactor.redact(JSON.stringify({ password: secret })).text;
      return (JSON.parse(output) as { password: string }).password;
    };
    const first = seed(low);
    const second = seed(short);
    const unknown = first.replace(/[0-9a-f]{16}(?=\])/, () => randomBytes(8).toString('hex'));
    const fragment = second.slice(0, -1);
    const result = redactor.restore(`${second} ${unknown} ${fragment} ${first} ${second}`);
    assert.deepEqual(result.restoredValues, [short, low]);
    assert.deepEqual(result.unresolved, [unknown]);
    assert.equal(result.value, `${short} ${unknown} ${fragment} ${low} ${short}`);
  });

  it('produces deterministic 16-hex HMAC handles and extends on collision without overwriting', () => {
    const key = Buffer.alloc(32, 7);
    const vault = createMemoryVault(key);

    const idA = vault.put('alpha-secret');
    assert.match(idA, /^[0-9a-f]{16}$/);
    assert.equal(vault.put('alpha-secret'), idA);
    assert.equal(vault.get(idA), 'alpha-secret');

    // Find two distinct values sharing the same 16-hex HMAC prefix.
    const prefix = createHmac('sha256', key)
      .update('base-val', 'utf8')
      .digest('hex')
      .slice(0, 16);
    const baseId = vault.put('base-val');
    assert.equal(baseId, prefix);

    const seen = new Set<string>([idA, baseId]);
    for (let i = 0; i < 200; i++) {
      const val = `secret-${i}`;
      const id = vault.put(val);
      assert.ok(id.length >= 16);
      assert.equal(vault.get(id), val);
      assert.ok(!seen.has(id));
      seen.add(id);
    }
  });

  it('extends handle id on prefix collision in file vault without overwriting existing entry', async () => {
    const { writeFileSync } = await import('node:fs');
    const dir = mkdtempSync(join(tmpdir(), 'dsh-redact-collide-'));
    try {
      const key = Buffer.alloc(32, 9);
      writeFileSync(join(dir, 'hmac.key'), key, { mode: 0o600 });

      const newSecret = 'new-colliding-secret';
      const fullDigest = createHmac('sha256', key)
        .update(newSecret, 'utf8')
        .digest('hex');
      const prefix16 = fullDigest.slice(0, 16);
      const prefix17 = fullDigest.slice(0, 17);

      // Seed vault.jsonl with a different value occupying the 16-hex prefix (and 17-hex).
      const lines = [
        JSON.stringify({ id: prefix16, value: 'existing-one' }),
        JSON.stringify({ id: prefix17, value: 'existing-two' }),
      ].join('\n') + '\n';
      writeFileSync(join(dir, 'vault.jsonl'), lines, { mode: 0o600 });

      const vault = createFileVault(dir);
      const allocated = vault.put(newSecret);
      assert.equal(allocated, fullDigest.slice(0, 18));
      assert.equal(vault.get(prefix16), 'existing-one');
      assert.equal(vault.get(prefix17), 'existing-two');
      assert.equal(vault.get(allocated), newSecret);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('persists entries across file vault reloads with 0600 permissions', () => {
    const dir = mkdtempSync(join(tmpdir(), 'dsh-redact-vault-'));
    try {
      const v1 = createFileVault(dir);
      const id1 = v1.put('persisted-secret-one');
      const id2 = v1.put('persisted-secret-two');

      const keyStat = statSync(join(dir, 'hmac.key'));
      const vaultStat = statSync(join(dir, 'vault.jsonl'));
      assert.equal(keyStat.mode & 0o777, 0o600);
      assert.equal(vaultStat.mode & 0o777, 0o600);

      const v2 = createFileVault(dir);
      assert.equal(v2.get(id1), 'persisted-secret-one');
      assert.equal(v2.get(id2), 'persisted-secret-two');
      assert.equal(v2.put('persisted-secret-one'), id1);
      assert.deepEqual(new Set(v2.values()), new Set(['persisted-secret-one', 'persisted-secret-two']));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('restores complete handles, reports unresolved and shellUnsafe, and leaves truncated handles untouched', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 3));
    const redactor = createRedactor({ rules: EMPTY_RULES, formats: [], vault });

    const safeSecret = 'Abc_123.def/ghi=jkl~+';
    const unsafeSecret = "p@ss'with spaces$and!bang";
    const idSafe = vault.put(safeSecret);
    const idUnsafe = vault.put(unsafeSecret);

    const hSafe = `[::redaction__${idSafe}]`;
    const hUnsafe = `[::redaction__${idUnsafe}]`;
    const hMissing = '[::redaction__0000000000000000]';
    const truncated = '[::redaction__12345678]';

    const input = `cmd --a ${hSafe} --b ${hUnsafe} --c ${hMissing} --d ${truncated}`;
    const res = redactor.restore(input);

    assert.equal(
      res.value,
      `cmd --a ${safeSecret} --b ${unsafeSecret} --c ${hMissing} --d ${truncated}`,
    );
    assert.deepEqual(res.unresolved, [hMissing]);
    assert.deepEqual(res.shellUnsafe, [unsafeSecret]);
    assert.match(hSafe, new RegExp(`^${HANDLE_PATTERN.source}$`));
  });

  it('restores host-shaped values into a bash word and still refuses values carrying shell syntax', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 6));
    const redactor = createRedactor({ rules: EMPTY_RULES, formats: [], vault });

    // Ordinary unquoted bash words: these expand to nothing and must stay usable.
    const usable = [
      `svc-${randomBytes(4).toString('hex')}@build01.local`,
      'https://ci.internal.example.com:8443/jobs,artifacts%2Fpath',
      'deploy/key.pem~v2=stage,canary',
    ];
    // Quoting, expansion, separators and globbing are interpreted by bash.
    const refused = [
      'pass;echo pwned',
      'pass\"quoted\"',
      'pass$(id)',
      'pass|tee',
    ];

    const values = [...usable, ...refused];
    const handles = values.map(value => `[::redaction__${vault.put(value)}]`);
    const res = redactor.restore(handles.join(' '));
    assert.equal(res.value, values.join(' '));
    assert.deepEqual(res.unresolved, []);
    assert.deepEqual(res.shellUnsafe, refused);
  });

  it('stores exact raw source text in vault so restore(redact(t)) === t for JSON escapes and nested JSON', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 31));
    const redactor = createRedactor({ rules: EMPTY_RULES, formats: [], vault });

    const jsonEscaped = JSON.stringify({
      password: 'p"q\\r\nline2',
      message: 'prefix "quoted" https://x.test?password=s"t\\u',
    });
    const r1 = redactor.redact(jsonEscaped);
    assert.ok(!r1.text.includes('p\\"q'));
    assert.ok(!r1.text.includes('s\\"t'));
    assert.doesNotThrow(() => JSON.parse(r1.text));
    assert.equal(redactor.restore(r1.text).value, jsonEscaped);

    const nestedEscaped = JSON.stringify({
      payload: JSON.stringify({ password: 'inner"quote\\slash' }),
    });
    const r2 = redactor.redact(nestedEscaped);
    assert.ok(!r2.text.includes('inner'));
    assert.doesNotThrow(() => JSON.parse(r2.text));
    assert.equal(redactor.restore(r2.text).value, nestedEscaped);
  });

  it('masks whole raw scalar when YAML has unmapped escapes or > / | block scalars and restores verbatim', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 32));
    const redactor = createRedactor({ rules: EMPTY_RULES, formats: [], vault });

    // Double-quoted YAML with \u03c0 escape before URL must mask whole scalar (even for short <4-char secret).
    const yamlEscaped = 'message: "\\u03c0 at https://x.test?password=s1"\nother: ok\n';
    const rEsc = redactor.redact(yamlEscaped);
    assert.ok(!rEsc.text.includes('s1'));
    assert.match(rEsc.text, /^message: "\[::redaction__[0-9a-f]{16,}\]"\nother: ok\n$/);
    assert.equal(redactor.restore(rEsc.text).value, yamlEscaped);

    // Single-quoted YAML with '' escape.
    const yamlSingle = "message: 'it''s https://x.test?password=s2'\nother: ok\n";
    const rSingle = redactor.redact(yamlSingle);
    assert.ok(!rSingle.text.includes('s2'));
    assert.match(rSingle.text, /^message: '\[::redaction__[0-9a-f]{16,}\]'\nother: ok\n$/);
    assert.equal(redactor.restore(rSingle.text).value, yamlSingle);

    // Folded block scalar (>).
    const yamlFolded = 'message: >\n  https://x.test?password=s3\n  more\nother: ok\n';
    const rFolded = redactor.redact(yamlFolded);
    assert.ok(!rFolded.text.includes('s3'));
    assert.match(rFolded.text, /^message: \[::redaction__[0-9a-f]{16,}\]\nother: ok\n$/);
    assert.equal(redactor.restore(rFolded.text).value, yamlFolded);

    // Literal block scalar (|).
    const yamlLiteral = 'message: |\n  line1\n  https://x.test?password=s4\nother: ok\n';
    const rLiteral = redactor.redact(yamlLiteral);
    assert.ok(!rLiteral.text.includes('s4'));
    assert.match(rLiteral.text, /^message: \[::redaction__[0-9a-f]{16,}\]\nother: ok\n$/);
    assert.equal(redactor.restore(rLiteral.text).value, yamlLiteral);

    // Plain/un-escaped double-quoted YAML scalar keeps 1:1 sub-offset masking.
    const yamlClean = 'message: "at https://x.test?password=cleanSubSecret"\n';
    const rClean = redactor.redact(yamlClean);
    assert.ok(!rClean.text.includes('cleanSubSecret'));
    assert.ok(rClean.text.includes('message: "at https://x.test?password=[::redaction__'));
    assert.equal(redactor.restore(rClean.text).value, yamlClean);
  });
});
