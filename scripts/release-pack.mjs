// Pack the release tarball, check its contents, and write SHA256SUMS and release notes.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
if (process.env.GITHUB_REF_TYPE === 'tag') {
  assert.equal(process.env.GITHUB_REF_NAME, `v${pkg.version}`, 'Tag must match package.json version');
}
const destination = '.artifacts/release';
mkdirSync(destination, { recursive: true });
execFileSync('pnpm', ['pack', '--pack-destination', destination], { stdio: 'inherit' });
const filename = `${pkg.name}-${pkg.version}.tgz`;
const tarball = join(destination, filename);
const entries = execFileSync('tar', ['-tzf', tarball], { encoding: 'utf8' }).trim().split('\n');
assert(!entries.some((e) => /^package\/(node_modules|src|tests|eval|scripts|\.work|\.artifacts|\.github)\//.test(e)), 'Archive contains development files');
for (const required of ['dist/index.js', 'dist/index.d.ts', 'cordis.patch.yml', 'rules/redaction-rules.yaml', 'rules/gitleaks.generated.json']) {
  assert(entries.includes(`package/${required}`), `Missing ${required}`);
}
const packed = JSON.parse(execFileSync('tar', ['-xOf', tarball, 'package/package.json'], { encoding: 'utf8' }));
assert.equal(packed.dsh?.bundle?.patch, './cordis.patch.yml', 'Missing dsh.bundle.patch declaration');
for (const section of ['dependencies', 'peerDependencies']) {
  for (const [name, version] of Object.entries(packed[section] ?? {})) {
    assert(!/^(file:|link:|workspace:)/.test(version), `Nonportable dependency: ${name}`);
  }
}
const digest = createHash('sha256').update(readFileSync(tarball)).digest('hex');
writeFileSync(join(destination, 'SHA256SUMS'), `${digest}  ${filename}\n`);
writeFileSync(join(destination, 'release-notes.md'), `Prebuilt ${pkg.name} ${pkg.version} with \`dsh.bundle\` declaration (\`cordis.patch.yml\`). See README.md.\n`);
console.log(`Verified ${tarball}: ${entries.length} entries, SHA-256 ${digest}`);
