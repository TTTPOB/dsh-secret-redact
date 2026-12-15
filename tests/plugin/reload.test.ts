import assert from 'node:assert/strict';
import { renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { inspect } from 'node:util';
import { ToolCallId } from '@deepseek-ai/dsh-llm';
import { executeModelToolFixture } from '@deepseek-ai/dsh-tool-testkit';
import { defineTool } from '@deepseek-ai/dsh-tools';
import * as plugin from '../../src/index.ts';
import { createDshTestRig, synthShortSecret } from './harness.ts';

const patch = (key: string) => `version: 1\ngeneric: { keys: { $add: [${key}] } }\n`;
const base = (key: string) => `version: 1\ngeneric: { keys: [${key}] }\n`;
const formats = (pattern: string) => JSON.stringify([{ id: 'probe', pattern, source: 'https://example.org' }]);

test('HMR rebuilds from all external files, preserves session and handles, and disposes watches', async t => {
  const rig = await createDshTestRig();
  t.after(() => rig.dispose());
  const { ctx, vaultDir, rootDir } = rig;
  const watches = new Map<string, () => Promise<void>>();
  ctx.provide('hmr', {
    async watchConfig(path: string, refresh: () => Promise<void>) {
      watches.set(path, refresh);
      return async () => { watches.delete(path); };
    },
  });
  const warnings: string[] = [];
  ctx.logger.exporter({ export(message) {
    if (message.type === 'warn') warnings.push(inspect(message.args));
  } });
  const rulesPath = join(rootDir, 'base.yaml');
  const formatsPath = join(rootDir, 'formats.json');
  const rulesPatchPath = join(rootDir, 'patch.yaml');
  writeFileSync(rulesPath, base('first_base'));
  writeFileSync(formatsPath, '[]');
  writeFileSync(rulesPatchPath, patch('first_patch'));
  const fiber = await ctx.plugin(plugin, { vaultDir, rulesPath, formatsPath, rulesPatchPath });
  await t.waitFor(() => assert.equal(watches.size, 3));

  let observed = '';
  ctx.tools.register(defineTool({
    name: 'echo_probe', description: 'Echo a synthetic test input',
    parameters: { text: { type: 'string', required: true } },
    output: { schema: { type: 'string' }, render: (_, text) => [{ type: 'text', text }] },
    async execute({ text }: { text: string }) { observed = text; return text; },
  }));
  let seq = 0;
  async function echo(text: string) {
    const result = await executeModelToolFixture(ctx, {
      callId: ToolCallId(`probe-${++seq}`), name: 'echo_probe', arguments: { text },
      signal: new AbortController().signal,
    });
    assert.equal(result.isError, false);
    return result.content.map(b => b.type === 'text' ? b.text : '').join('');
  }
  async function replace(path: string, content: string) {
    writeFileSync(`${path}.tmp`, content);
    renameSync(`${path}.tmp`, path);
    await watches.get(path)!();
  }
  const masked = async (key: string) => {
    const output = await echo(`${key}=${synthShortSecret(`x${seq}_`)}`);
    return new RegExp(plugin.HANDLE_PATTERN.source).test(output);
  };
  assert.ok(await masked('first_base'));
  assert.ok(!await masked('password'), 'the external base replaces the package rules');
  const value = synthShortSecret();
  const [handle] = (await echo(`first_patch=${value}`)).match(plugin.HANDLE_PATTERN) ?? [];
  assert.ok(handle);
  await replace(rulesPatchPath, patch('second_patch'));
  assert.ok(await masked('second_patch'));
  assert.ok(!await masked('first_patch'));
  assert.equal(await echo(value), handle, 'short session-only candidate survives reload');
  assert.equal(await echo(handle), handle);
  assert.equal(observed, value, 'tool still receives the original value');

  await replace(rulesPath, 'version: 1\ngeneric: { kyes: [sample] }\n');
  assert.ok(await masked('first_base'), 'a misspelled field must not erase the active base rules');
  await replace(rulesPath, base('second_base'));
  assert.ok(await masked('second_base'));
  assert.ok(!await masked('first_base'));
  assert.ok(await masked('second_patch'));
  const marker = synthShortSecret('fmt_');
  await replace(formatsPath, formats(`${marker}[`));
  assert.ok(warnings.length > 0);
  assert.ok(!warnings.join('').includes(marker));
  assert.ok(await masked('second_base'));
  assert.equal(await echo(marker), marker);
  await replace(formatsPath, formats(marker));
  assert.match(await echo(marker), plugin.HANDLE_PATTERN);
  await fiber.dispose();
  assert.equal(watches.size, 0);
});

test('a patch extends bundled rules at startup without an HMR service', async t => {
  const rig = await createDshTestRig();
  t.after(() => rig.dispose());
  const rulesPatchPath = join(rig.rootDir, 'patch.yaml');
  writeFileSync(rulesPatchPath, patch('patch_probe'));
  await rig.ctx.plugin(plugin, { vaultDir: rig.vaultDir, rulesPatchPath });
  const path = join(rig.workspaceDir, 'probe.json');
  const values = { password: synthShortSecret(), patch_probe: synthShortSecret('q_') };
  writeFileSync(path, JSON.stringify(values));
  const result = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('read-probe'), name: 'read', arguments: { file_path: path },
    signal: new AbortController().signal,
  });
  assert.equal(result.isError, false);
  const text = result.content.map(b => b.type === 'text' ? b.text : '').join('');
  assert.equal(text.match(plugin.HANDLE_PATTERN)?.length, 2);
});

test('invalid initial files fail without exposing parser or RegExp inputs', async t => {
  const rig = await createDshTestRig();
  t.after(() => rig.dispose());
  const rulesPatchPath = join(rig.rootDir, 'invalid.yaml');
  const marker = synthShortSecret();
  writeFileSync(rulesPatchPath, `version: 1\ngeneric: [${marker}`);
  const formatsPath = join(rig.rootDir, 'invalid.json');
  writeFileSync(formatsPath, formats(`${marker}[`));
  const rulesPath = join(rig.rootDir, 'malformed.yaml');
  writeFileSync(rulesPath, `version: 1\ngeneric: { keys: ${marker} }`);
  for (const config of [{ rulesPatchPath }, { formatsPath }, { rulesPath }, { rulesPath: rulesPatchPath }]) {
    assert.throws(() => plugin.apply(rig.ctx, { vaultDir: rig.vaultDir, ...config }),
      (error: Error) => !inspect(error).includes(marker));
  }
});
