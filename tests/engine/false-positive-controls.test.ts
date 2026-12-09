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

  it('needs a longer run before a separated identifier counts as a secret', () => {
    const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 61)) });
    const plain = opaque(15);
    const withSeparators = separated(plain);

    const plainRes = redactor.redact(`key = ${plain}`);
    assert.ok(!plainRes.text.includes(plain), 'opaque run must be masked');
    assert.equal(redactor.restore(plainRes.text).value, `key = ${plain}`);

    const sepRes = redactor.redact(`key = ${withSeparators}`);
    assert.ok(
      withSeparators.length > plain.length && withSeparators.length < 20,
      'the separated form must stay a short identifier',
    );
    assert.equal(sepRes.text, `key = ${withSeparators}`);
  });

  it('leaves a chain of ordinary words alone in every context', () => {
    const redactor = createRedactor({ rules, formats: [], vault: createMemoryVault(Buffer.alloc(32, 62)) });
    // The long chains are dense enough that the statistical layer scores them, so only the
    // word-chain exemption keeps them intact.
    for (const chain of [
      'hrim.thil.dalk.lorn',
      'bren.lorn.nu.quor',
      'quor.to.neth.7',
      'granethquen.kelmir.danlo',
      'durdurthil.torthilrow.gramirthil',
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
    for (const chain of ['hrim.thil.dalk.lorn', 'granethquen.kelmir.danlo']) {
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

    const phrase = `${opaque(20)} hrim-thil-dalk`;
    vault.put(phrase);
    const phraseRes = redactor.redact(`note: ${phrase} done`);
    assert.ok(
      phraseRes.text.includes('hrim-thil-dalk'),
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
});
