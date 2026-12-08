// Install the packed tarball into a fresh project next to its peers and load the built plugin.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const tarball = resolve('.artifacts/release', `${pkg.name}-${pkg.version}.tgz`);
const root = mkdtempSync(join(tmpdir(), `${pkg.name}-consumer-`));
process.on('exit', () => rmSync(root, { recursive: true, force: true }));
const dependencies = { ...pkg.peerDependencies, [pkg.name]: `file:${tarball}` };
writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'consumer', private: true, type: 'module', dependencies }, null, 2));
writeFileSync(join(root, 'pnpm-workspace.yaml'), 'autoInstallPeers: true\nverifyDepsBeforeRun: false\n');
execFileSync('pnpm', ['install', '--ignore-scripts'], { cwd: root, stdio: 'inherit' });
writeFileSync(join(root, 'smoke.mjs'), `
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import * as plugin from ${JSON.stringify(pkg.name)};
assert.equal(typeof plugin.apply, 'function');
assert.equal(typeof plugin.name, 'string');
assert.ok(plugin.Config);
assert.ok(existsSync(plugin.defaultRulesPath()));
assert.ok(existsSync(plugin.defaultFormatsPath()));
console.log('consumer smoke ok:', plugin.name);
`);
execFileSync(process.execPath, ['smoke.mjs'], { cwd: root, stdio: 'inherit' });
