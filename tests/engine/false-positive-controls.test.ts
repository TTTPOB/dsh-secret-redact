import assert from 'node:assert/strict';
import { randomInt } from 'node:crypto';
import { describe, it } from 'node:test';
import type { RuleFile } from '../../src/contracts.ts';
import { createMemoryVault, createRedactor } from '../../src/engine/index.ts';

function baseRules(): RuleFile {
  return {
    version: 1,
    generic: {
      keys: ['password', 'api_key'],
      envSuffixes: [],
      headers: [],
      queryParams: [],
      cliFlags: [],
    },
    software: [],
    formats: [],
    notSecret: { keys: [], formats: [] },
    noSecrets: [],
  };
}

// Ambiguous characters are left out so a generated value never looks like a word chain.
const OPAQUE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';

function opaque(len: number): string {
  let out = '';
  for (let i = 0; i < len; i++) out += OPAQUE_ALPHABET[randomInt(OPAQUE_ALPHABET.length)];
  return out;
}

/** The same characters with a separator inserted every four positions. */
function separated(value: string): string {
  return value.replace(/(.{4})/g, '$1-').replace(/-$/, '');
}

describe('Statistical false-positive controls', () => {
  const rules = baseRules();

  it('masks separated random tokens and merges single -/_ runs without flagging gpt-6-luna or wordy identifiers', () => {
    const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 61)) });
    const plain = opaque(15);
    const withSeparators = separated(plain);

    const plainRes = redactor.redact(`key = ${plain}`);
    assert.ok(!plainRes.text.includes(plain), 'opaque run must be masked');
    assert.equal(redactor.restore(plainRes.text).value, `key = ${plain}`);

    const sepRes = redactor.redact(`key = ${withSeparators}`);
    assert.ok(!sepRes.text.includes(withSeparators), 'separated random token must be masked');
    assert.equal(redactor.restore(sepRes.text).value, `key = ${withSeparators}`);

    // Deterministic -/_ merge check: `syn` is wordy (wordyShare = 3/15 = 0.20 > 0.1) and each
    // non-wordy segment is 4 chars (< 12), so only merging across single `-` / `_` reaches >= 12.
    const merged = 'syn_k9Pm-qR7v_z2Lx';
    const mergedRes = redactor.redact(`token = ${merged}`);
    assert.ok(!mergedRes.text.includes(merged), 'adjacent non-wordy segments across -/_ must merge');
    assert.equal(redactor.restore(mergedRes.text).value, `token = ${merged}`);

    // Non-dash/underscore separators (`.`, `:`) must NOT merge non-wordy segments.
    for (const unmerged of ['syn_k9Pm.qR7v.z2Lx', 'syn_k9Pm:qR7v:z2Lx']) {
      assert.equal(redactor.redact(`token = ${unmerged}`).text, `token = ${unmerged}`);
    }

    // Pin boundary identifier gpt-6-luna (wordyShare = 1/8 = 0.125 > 0.1) and other identifiers.
    for (const ident of [
      'gpt-6-luna',
      'llab3-strata',
      'known:known:vault@0-12',
      'r7525-node3',
      'gemini-4-hydrogen',
    ]) {
      for (const text of [`model = ${ident}`, `Selected ${ident} for check`]) {
        assert.equal(redactor.redact(text).text, text, `${ident} must stay intact`);
      }
    }
    // Lower minLength below 10 so gpt-6-luna reaches wordyShare scoring (0.125 > 0.1).
    const shortFloorRedactor = createRedactor({
      rules,
      formats: [],
      vault: createMemoryVault(Buffer.alloc(32, 67)),
      statistical: { minLength: 8 },
    });
    assert.equal(shortFloorRedactor.redact('model = gpt-6-luna').text, 'model = gpt-6-luna');
  });

  it('leaves a chain of ordinary words alone in every context', () => {
    const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 62)) });
    for (const chain of [
      'config.server.timeout.retry',
      'build-cache-warmup-v2',
      'service.router.health.check',
      'request.handler.stream.codec',
      'storage.bucket.policy.version',
    ]) {
      for (const text of [
        `filter = ${chain} enabled`,
        `the loader used ${chain} for the shard`,
        `{"selector":"${chain}","mode":"strict"}`,
      ]) {
        assert.equal(redactor.redact(text).text, text, 'word chain must stay intact');
      }
    }
  });

  it('scores the opaque runs of a code fragment instead of the whole fragment', () => {
    const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 63)) });
    for (const text of [
      '{"pattern":"^[a-z]{3,9}$|\\\\d{2,4}$|^[A-Z][a-z]{2,}$"}',
      'grep -nE "^(TODO|FIXME|NOTE):[a-z]{3,8}$|^[a-z]{4,9}:[0-9]{2,4}$" src/index.ts',
      '{"cmd":"sed -e s/foo/bar/g -e s/[a-z]{3,9}$/x/y/g -e s/a\\\\/b/c/g"}',
    ]) {
      assert.equal(redactor.redact(text).text, text, 'code fragment must stay intact');
    }
  });

  it('keeps masking an opaque value inside a code fragment', () => {
    const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 64)) });
    const secret = opaque(20);
    const text = `{"cmd":"grep -nE \\"^[a-z]{3,8}$\\" src/index.ts","api_key":"${secret}"}`;
    const res = redactor.redact(text);
    assert.ok(!res.text.includes(secret));
    assert.equal(redactor.restore(res.text).value, text);
  });

  it('stops propagating a vault value that no longer passes the statistical gates', () => {
    const vault = createMemoryVault(Buffer.alloc(32, 65));
    const redactor = createRedactor({ rules, formats: [], vault });

    // Values an older build learned for ordinary text must not spread forever, both for a
    // short identifier and for a long chain that the statistical layer still scores.
    for (const chain of ['config.server.timeout.retry', 'build-cache-warmup-v2']) {
      vault.put(chain);
      const chainText = `the loader used ${chain} for the shard`;
      assert.equal(redactor.redact(chainText).text, chainText);
    }

    // A value shorter than the current statistical floor is not propagated either.
    const short = opaque(10);
    vault.put(short);
    assert.equal(redactor.redact(`reused ${short} later`).text, `reused ${short} later`);

    // A stored slice that is a fragment of source text must not be propagated either.
    const fragment = 'keshmirnethsiv","thilvaybrenloren';
    vault.put(fragment);
    const fragmentText = `dump {"a":"${fragment}"} end`;
    assert.ok(redactor.redact(fragmentText).text.includes('thilvaybrenloren'));

    const phrase = `${opaque(20)} server-timeout-retry`;
    vault.put(phrase);
    const phraseRes = redactor.redact(`note: ${phrase} done`);
    assert.ok(
      phraseRes.text.includes('server-timeout-retry'),
      'a two-word vault value must not be propagated as one credential',
    );

    // Values that still look opaque keep propagating, and the handle still restores.
    const learned = opaque(20);
    vault.put(learned);
    const learnedText = `reused ${learned} later`;
    const learnedRes = redactor.redact(learnedText);
    assert.ok(!learnedRes.text.includes(learned));
    assert.equal(redactor.restore(learnedRes.text).value, learnedText);
  });

  it('judges assignment RHS through the same run-splitting path as bare tokens and structured leaves while keeping isAssignmentRhs', () => {
    const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 66)) });
    const secret = opaque(20);

    // Fragmented source snippet on an assignment RHS must split its runs instead of masking the whole RHS.
    const rhsWithSecret = `payload="\\"prefix\\"${secret}"`;
    const bareWithSecret = `"prefix"${secret}`;
    const jsonWithSecret = `{"payload":"\\"prefix\\"${secret}"}`;

    const rhsRes = redactor.redact(rhsWithSecret);
    const bareRes = redactor.redact(bareWithSecret);
    const jsonRes = redactor.redact(jsonWithSecret);
    assert.ok(!rhsRes.text.includes(secret) && rhsRes.text.includes('prefix'));
    assert.ok(!bareRes.text.includes(secret) && bareRes.text.includes('prefix'));
    assert.ok(!jsonRes.text.includes(secret) && jsonRes.text.includes('prefix'));
    assert.equal(rhsRes.hits.length, 1);
    assert.equal(rhsRes.hits[0]!.end - rhsRes.hits[0]!.start, secret.length);
    assert.equal(redactor.restore(rhsRes.text).value, rhsWithSecret);

    // A harmless fragmented RHS must stay unmasked just like a bare token and JSON leaf.
    const safeExpr = 'matcher="^(TODO|FIXME):[a-z]{3,8}$"';
    assert.equal(redactor.redact(safeExpr).text, safeExpr);

    // Assignment RHS still bypasses bare-token path exemptions.
    const opaquePath = `/${opaque(14)}/${opaque(14)}`;
    assert.equal(redactor.redact(`seen ${opaquePath}`).text, `seen ${opaquePath}`);
    assert.ok(!redactor.redact(`cfg=${opaquePath}`).text.includes(opaquePath));
  });

  it('keeps lone punctuation intact unless paired quotes, key-value syntax, or unparsed code structure appears', () => {
    const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 68)) });
    const rhsPassword = `N=${opaque(10)}:${opaque(10)}#${opaque(8)}`;
    const rhsText = `item=${rhsPassword}`;
    const rhsRes = redactor.redact(rhsText);
    assert.deepEqual(
      rhsRes.hits.map(({ start, end }) => rhsText.slice(start, end)),
      [rhsPassword],
    );

    const jsonLeafSecret = `${opaque(12)}:${opaque(8)}#${opaque(6)}[0]`;
    const jsonText = JSON.stringify({ payload: jsonLeafSecret });
    const jsonRes = redactor.redact(jsonText);
    assert.deepEqual(
      jsonRes.hits.map(({ start, end }) => jsonText.slice(start, end)),
      [jsonLeafSecret],
    );
  });

  it('scans inside whitespace-containing quoted strings without scoring the whole phrase', () => {
    const v1 = opaque(18);
    const v2 = opaque(18);
    const v3 = opaque(18);
    const v4 = opaque(18);

    const positives: Array<[string, string[]]> = [
      [`bash -c "export P=\\"${v1}\\"; run"`, [v1]],
      [`ssh host "curl -H 'X-Key: ${v2}' https://example.com"`, [v2]],
      [`sh -c "mytool --opt ${v3} --verbose"`, [v3]],
      [`ssh host "curl -H 'X-Key: ${v2}' https://user:${v4}@example.com/${v3}"`, [v4, v3, v2]],
    ];
    for (const [input, expected] of positives) {
      const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 69)) });
      const res = redactor.redact(input);
      for (const secret of expected) {
        assert.ok(!res.text.includes(secret), `expected ${secret} to be masked`);
      }
      assert.deepEqual(
        res.hits.map(({ start, end }) => input.slice(start, end)).sort(),
        [...expected].sort(),
        `exact value span mismatch for ${input}`,
      );
      assert.equal(redactor.restore(res.text).value, input);
    }

    const negatives = [
      'git commit -m "fix the cache warmup for build-v2 runners"',
      'bash -c "export P=\\"fix the cache warmup for build-v2 runners\\"; run"',
      'ssh host "curl -H \'X-Key: connectionPoolTimeout\' https://example.com"',
    ];
    for (const safe of negatives) {
      const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 69)) });
      const res = redactor.redact(safe);
      assert.equal(res.text, safe);
      assert.equal(res.hits.length, 0);
    }
  });

  it('keeps existing field and format hits intact without duplicating hits inside quoted strings', () => {
    const redactor = createRedactor({
      rules,
      formats: [{ id: 'test-x-key-hdr', pattern: "X-Key:\\s*([A-Za-z0-9]{16,})", secretGroup: 1, source: 'test' }],
      vault: createMemoryVault(Buffer.alloc(32, 70)),
    });
    const pwSecret = opaque(18);
    const hdrSecret = opaque(18);

    const fieldText = `bash -c "export password=\\"${pwSecret}\\"; run"`;
    const fieldRes = redactor.redact(fieldText);
    assert.equal(fieldRes.hits.length, 1);
    assert.equal(fieldRes.hits[0]!.layer, 'field');
    assert.ok(!fieldRes.text.includes(pwSecret));
    assert.equal(redactor.restore(fieldRes.text).value, fieldText);

    const fmtText = `ssh host "curl -H 'X-Key: ${hdrSecret}' https://example.com"`;
    const fmtRes = redactor.redact(fmtText);
    assert.equal(fmtRes.hits.length, 1);
    assert.equal(fmtRes.hits[0]!.layer, 'format');
    assert.ok(!fmtRes.text.includes(hdrSecret));
    assert.equal(redactor.restore(fmtRes.text).value, fmtText);
  });
});
