import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { convertRe2ToJs, importGitleaksToml } from '../../scripts/import-gitleaks.mjs';
import { compileFormatRules, scanFormatRules, shannonEntropy } from '../../src/engine/format.ts';

describe('import-gitleaks RE2 conversion and rule import', () => {
  it('converts leading (?i), mid-branch (?i), (?-i:), (?s:), \\z, and POSIX classes', () => {
    const leading = convertRe2ToJs('(?i)prefix_[a-z]{4}\\z');
    assert.equal(leading.ok, true);
    assert.equal(leading.flags, 'i');
    const reLeading = new RegExp(leading.pattern, leading.flags);
    assert.equal(reLeading.test('PREFIX_ABCD'), true);
    assert.equal(reLeading.test('PREFIX_ABCDx'), false);

    const posix = convertRe2ToJs('\\b(pat[[:alnum:]]{4})\\b');
    assert.equal(posix.ok, true);
    const rePosix = new RegExp(posix.pattern, posix.flags);
    assert.equal(rePosix.test('patA1b2'), true);
    assert.equal(rePosix.test('pat:1b2'), false);

    const midBranch = convertRe2ToJs('cmd (?:"(?i)(?:Auth: ([a-z]+))"|\\x27(?i)(?:Auth: ([a-z]+))\\x27)');
    assert.equal(midBranch.ok, true);
    const reMid = new RegExp(midBranch.pattern, midBranch.flags);
    assert.equal(reMid.test('cmd "AUTH: abc"'), true);
    assert.equal(reMid.test("cmd 'auth: abc'"), true);
    assert.equal(reMid.test("cmd \"auth: abc'"), false);
  });

  it('excludes generic/path-only rules, reports failures without emitting broken rules, and splits multi-branch captures', () => {
    const syntheticToml = `
[[rules]]
id = "generic-api-key"
regex = '''(?i)api_key=([a-z0-9]{16})'''
entropy = 3.5
keywords = ["api"]

[[rules]]
id = "pkcs12-file"
path = '''(?i)\\.p12$'''

[[rules]]
id = "unsupported-unicode-prop"
regex = '''\\p{L}+_secret'''
keywords = ["secret"]

[[rules]]
id = "single-cap"
regex = '''\\b(tok_[a-z0-9]{8})\\b'''
keywords = ["TOK_"]
  [[rules.allowlists]]
  regexes = ['''tok_00000000''']
  stopwords = ["example"]

[[rules]]
id = "dual-branch"
regex = '''(?i)foo=([0-9]{6})|\\b(BAR_[A-Z]{6})\\b'''
keywords = ["foo", "bar_"]
`;

    const report = importGitleaksToml(syntheticToml, 'https://example.test/gitleaks.toml');

    assert.equal(report.excluded.some((e) => e.id === 'generic-api-key'), true);
    assert.equal(report.excluded.some((e) => e.id === 'pkcs12-file'), true);
    assert.equal(report.failed.some((f) => f.id === 'unsupported-unicode-prop'), true);
    assert.equal(report.rules.some((r) => r.id === 'unsupported-unicode-prop'), false);

    const single = report.rules.find((r) => r.id === 'single-cap');
    assert.ok(single);
    assert.equal(single.secretGroup, 1);
    assert.deepEqual(single.keywords, ['tok_']);
    assert.deepEqual(single.allowlist, { regexes: ['tok_00000000'], stopwords: ['example'] });

    const branch1 = report.rules.find((r) => r.id === 'dual-branch-1');
    const branch2 = report.rules.find((r) => r.id === 'dual-branch-2');
    assert.ok(branch1);
    assert.ok(branch2);
    assert.equal(branch1.secretGroup, 1);
    assert.equal(branch2.secretGroup, 1);
    assert.equal(new RegExp(branch1.pattern, branch1.flags || '').exec('FOO=123456')?.[1], '123456');
    assert.equal(new RegExp(branch2.pattern, branch2.flags || '').exec('BAR_ABCDEF')?.[1], 'BAR_ABCDEF');
  });

  it('imports per-rule entropy and root allowlist regexes/stopwords while skipping path/commit allowlists', () => {
    const syntheticToml = `
[allowlist]
paths = ['''node_modules(?:/.*)?$''', '''\\.txt$''']
regexes = ['''(?i)^true|false|null$''', '''^\\$(?:[A-Z_]+)$''']
stopwords = ["abcdefghijklmnopqrstuvwxyz"]

[[rules]]
id = "prefixed-key"
regex = '''\\b(A3-[A-Z0-9]{6}-[A-Z0-9]{11}-[A-Z0-9]{5})\\b'''
entropy = 3.8
keywords = ["a3-"]

[[rules]]
id = "assigned-secret"
regex = '''(?i)myservice[a-z0-9_]*=([a-z0-9_]{12,})'''
entropy = 3.0
keywords = ["myservice"]
  [[rules.allowlists]]
  paths = ['''(?:^|/)README\\.md$''']
  [[rules.allowlists]]
  condition = "AND"
  paths = ['''\\.bb$''']
  regexes = ['''allow_only_in_bb_file''']

[[rules]]
id = "split-entropy"
regex = '''foo=([a-z0-9]{10})|bar=([a-z0-9]{10})'''
entropy = 2.8
`;

    const report = importGitleaksToml(syntheticToml, 'https://example.test/gitleaks.toml');
    assert.ok(report.globalAllowlist);
    assert.equal(report.globalAllowlist.regexes.length, 2);
    assert.deepEqual(report.globalAllowlist.stopwords, ['abcdefghijklmnopqrstuvwxyz']);

    const prefixed = report.rules.find((r) => r.id === 'prefixed-key');
    assert.equal(prefixed.entropy, 3.8);
    assert.equal(prefixed.allowlist.stopwords.includes('abcdefghijklmnopqrstuvwxyz'), true);
    assert.equal(prefixed.allowlist.regexes.some((re) => new RegExp(re).test('FALSE')), true);

    // Path-only allowlists and AND(paths, regexes) allowlists must not be imported.
    const assigned = report.rules.find((r) => r.id === 'assigned-secret');
    assert.equal(assigned.entropy, 3.0);
    assert.equal(assigned.allowlist.regexes.some((re) => re.includes('README')), false);
    assert.equal(assigned.allowlist.regexes.some((re) => re.includes('allow_only_in_bb_file')), false);

    // Split multi-branch rules inherit entropy and global allowlist.
    const s1 = report.rules.find((r) => r.id === 'split-entropy-1');
    const s2 = report.rules.find((r) => r.id === 'split-entropy-2');
    assert.equal(s1.entropy, 2.8);
    assert.equal(s2.entropy, 2.8);
  });

  it('enforces Shannon entropy gate on secretGroup capture and applies imported global allowlist in scanFormatRules', () => {
    const vaultEntropy = 3.8;
    const assignEntropy = 3.0;
    const syntheticToml = `
[allowlist]
regexes = ['''(?i)^true|false|null$''']
stopwords = ["abcdefghijklmnopqrstuvwxyz"]

[[rules]]
id = "vault-like"
regex = '''\\b(A3-[A-Z0-9]{6}-[A-Z0-9]{11}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5})\\b'''
secretGroup = 1
entropy = ${vaultEntropy}
keywords = ["a3-"]

[[rules]]
id = "service-assign"
regex = '''(?i)mySvc_k9X2mP7q=([a-zA-Z0-9]{12,30})'''
secretGroup = 1
entropy = ${assignEntropy}
keywords = ["mysvc_k9x2mp7q="]
`;

    const { rules } = importGitleaksToml(syntheticToml, 'https://example.test/gitleaks.toml');
    const compiled = compileFormatRules(rules);

    // Low-entropy placeholder matching pattern must be rejected by entropy gate.
    const lowVault = 'A3-XXXXXX-XXXXXXXXXXX-XXXXX-XXXXX-XXXXX';
    // High-entropy prefix (`mySvc_k9X2mP7q=`) with low-entropy secretGroup (`aaaaaaaaaaaa`) must still be rejected
    // because entropy is computed on the secretGroup capture, not the full regex match.
    const lowGroup = 'mySvc_k9X2mP7q=aaaaaaaaaaaa';
    // Stopword in secretGroup must be skipped by global allowlist.
    const stopwordMatch = 'mySvc_k9X2mP7q=abcdefghijklmnopqrstuvwxyz';
    // Real high-entropy secret must pass.
    const realVault = 'A3-K9MP2V-L5QR8W3Z7XN-4TY6B-8HC9D-1JF5G';
    const realAssign = 'mySvc_k9X2mP7q=x9K2mP7qR4wZ8nL3vT6y';

    assert.ok(shannonEntropy(lowVault) <= vaultEntropy);
    assert.ok(shannonEntropy(realVault) > vaultEntropy);
    assert.ok(shannonEntropy('mySvc_k9X2mP7q=') > assignEntropy);

    const text = [lowVault, lowGroup, stopwordMatch, realVault, realAssign].join('\n');
    const hits = scanFormatRules(text, text.toLowerCase(), compiled, []);
    const matchedValues = hits.map((h) => h.value);

    assert.equal(matchedValues.includes(lowVault), false);
    assert.equal(matchedValues.includes('aaaaaaaaaaaa'), false);
    assert.equal(matchedValues.includes('abcdefghijklmnopqrstuvwxyz'), false);
    assert.equal(matchedValues.includes(realVault), true);
    assert.equal(matchedValues.includes('x9K2mP7qR4wZ8nL3vT6y'), true);
  });
});
