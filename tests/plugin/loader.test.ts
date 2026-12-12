import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import test from 'node:test';
import { Context } from '@deepseek-ai/cordis';
import Include from '@deepseek-ai/cordis-plugin-include';
import Loader from '@deepseek-ai/cordis-plugin-loader';
import * as AgentRegistry from '@deepseek-ai/dsh-agent';
import * as AgentLoop from '@deepseek-ai/dsh-agent-loop';
import * as BashLocal from '@deepseek-ai/dsh-bash-local';
import * as FileSystem from '@deepseek-ai/dsh-fs-local';
import * as LlmRuntime from '@deepseek-ai/dsh-llm';
import * as SandboxLocal from '@deepseek-ai/dsh-sandbox-local';
import * as SandboxPolicy from '@deepseek-ai/dsh-sandbox-policy';
import { SessionId } from '@deepseek-ai/dsh-session';
import * as SessionStore from '@deepseek-ai/dsh-session-store';
import * as SessionData from '@deepseek-ai/dsh-session-data-persisted';
import * as SessionCheckpointPolicy from '@deepseek-ai/dsh-session-checkpoint-policy';
import * as SessionPersistenceJsonl from '@deepseek-ai/dsh-session-persistence-jsonl';
import * as SessionProjectionRegistry from '@deepseek-ai/dsh-session-projection';
import * as ShellEnv from '@deepseek-ai/dsh-shell-env';
import * as SubprocessLocal from '@deepseek-ai/dsh-subprocess-local';
import * as SystemPrompt from '@deepseek-ai/dsh-system-prompt';
import * as ToolBash from '@deepseek-ai/dsh-tool-bash';
import * as TimeoutPolicy from '@deepseek-ai/dsh-tool-call-timeout-policy';
import * as NativeToolRegistry from '@deepseek-ai/dsh-tool-registry-native';
import * as ToolFs from '@deepseek-ai/dsh-tool-fs';
import * as ToolRuntime from '@deepseek-ai/dsh-tools';
import { createUserMessage, ToolCallId } from '@deepseek-ai/dsh-llm';
import { defineTool } from '@deepseek-ai/dsh-tools';
import { executeModelToolFixture } from '@deepseek-ai/dsh-tool-testkit';
import * as WorkingDirectory from '@deepseek-ai/dsh-working-directory';
import { HANDLE_PATTERN } from '../../src/contracts.ts';
import * as plugin from '../../dist/index.js';
import { ScriptedMockAdapter, synthSecret, textResponse, toolCallResponse, waitForIdle } from './harness.ts';

test('Cordis Loader loads built plugin from cordis.yml, initializes 0600 vault, and toggles cleanly', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'dsh-secret-redact-loader-'));
  const workspace = join(root, 'workspace');
  const vaultDir = join(root, 'vault');
  mkdirSync(workspace, { recursive: true });
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const ctx = new Context();
  t.after(() => ctx.fiber.dispose());
  ctx.baseUrl = `${pathToFileURL(root).href}/`;

  const modules = new Map<string, unknown>([
    ['session', SessionStore],
    ['session-data', SessionData],
    ['session-projection', SessionProjectionRegistry],
    ['system-prompt', SystemPrompt],
    ['tools', ToolRuntime],
    ['fs-local', FileSystem],
    ['subprocess-local', SubprocessLocal],
    ['sandbox-local', SandboxLocal],
    ['sandbox-policy', SandboxPolicy],
    ['working-directory', WorkingDirectory],
    ['shell-env', ShellEnv],
    ['bash-local', BashLocal],
    ['native-tool-registry', NativeToolRegistry],
    ['tool-bash', ToolBash],
    ['tool-fs', ToolFs],
    [plugin.name, plugin],
  ]);

  const cordisYaml = [
    '- id: session',
    '  name: session',
    '- id: session-data',
    '  name: session-data',
    '- id: session-projection',
    '  name: session-projection',
    '- id: system-prompt',
    '  name: system-prompt',
    '  config:',
    '    includeHarnessIdentity: false',
    '    personaPrefix: ""',
    '- id: tools',
    '  name: tools',
    '- id: fs-local',
    '  name: fs-local',
    '  config:',
    `    cwd: ${JSON.stringify(workspace)}`,
    '- id: subprocess-local',
    '  name: subprocess-local',
    '- id: sandbox-local',
    '  name: sandbox-local',
    '- id: sandbox-policy',
    '  name: sandbox-policy',
    '  config:',
    '    mode: danger-full-access',
    '- id: working-directory',
    '  name: working-directory',
    '  config:',
    `    cwd: ${JSON.stringify(workspace)}`,
    '- id: shell-env',
    '  name: shell-env',
    '- id: bash-local',
    '  name: bash-local',
    '  config:',
    `    cwd: ${JSON.stringify(workspace)}`,
    '- id: native-tool-registry',
    '  name: native-tool-registry',
    '- id: tool-bash',
    '  name: tool-bash',
    '  config:',
    '    enableRunInBackground: false',
    '- id: tool-fs',
    '  name: tool-fs',
    '  config:',
    '    applyPatch: false',
    `- id: redact`,
    `  name: ${plugin.name}`,
    '  config:',
    `    vaultDir: ${JSON.stringify(vaultDir)}`,
  ].join('\n');

  const configPath = join(root, 'cordis.yml');
  writeFileSync(configPath, cordisYaml + '\n');

  await ctx.plugin(Loader);
  ctx.loader.builtins.include = Include;
  ctx.loader.internal = {
    version: 'v2',
    async import(specifier: string) {
      return modules.get(specifier);
    },
  };
  await ctx.loader.create({
    name: 'cordis:include',
    config: { path: pathToFileURL(configPath).href },
  });
  await ctx.loader.await();

  // Verify vault files created with 0600 permissions
  assert.equal(statSync(join(vaultDir, 'hmac.key')).mode & 0o777, 0o600);
  assert.equal(statSync(join(vaultDir, 'vault.jsonl')).mode & 0o777, 0o600);

  // Verify system prompt section registered
  const assembledOn = await ctx.systemPrompt.assemble({});
  assert.ok(assembledOn.sections.some(s => s.name === 'secret-redact'));

  // Verify tool redaction and restoration work through loaded plugin
  const secret = synthSecret('ldr_');
  const cfgPath = join(workspace, 'loader-cfg.json');
  const outPath = join(workspace, 'loader-out.txt');
  writeFileSync(cfgPath, JSON.stringify({ apiKey: secret }));

  const readRes = await executeModelToolFixture(ctx, {
    callId: ToolCallId('ldr-r1'),
    name: 'read',
    arguments: { file_path: cfgPath },
    signal: new AbortController().signal,
  });
  const readText = readRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!readText.includes(secret));
  const match = new RegExp(HANDLE_PATTERN.source).exec(readText);
  assert.ok(match, 'expected handle in loader read output');

  const bashRes = await executeModelToolFixture(ctx, {
    callId: ToolCallId('ldr-b1'),
    name: 'bash',
    arguments: {
      description: 'Write restored secret',
      command: `printf '%s' "${match[0]}" > ${JSON.stringify(outPath)}`,
    },
    signal: new AbortController().signal,
  });
  assert.equal(bashRes.isError, false);
  assert.equal(readFileSync(outPath, 'utf8'), secret);

  // Disable plugin dynamically and verify hooks & system prompt section are removed
  const entry = [...ctx.loader.entries()].find(e => e.options.id === 'redact');
  assert.ok(entry);
  await entry.update({ disabled: true });
  await ctx.loader.await();

  const assembledOff = await ctx.systemPrompt.assemble({});
  assert.ok(!assembledOff.sections.some(s => s.name === 'secret-redact'));

  const readUnredacted = await executeModelToolFixture(ctx, {
    callId: ToolCallId('ldr-r2'),
    name: 'read',
    arguments: { file_path: cfgPath },
    signal: new AbortController().signal,
  });
  const plainText = readUnredacted.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(plainText.includes(secret), 'disabled plugin must pass tool output through');
});

test('Loader keeps session-checkpoint-policy and timeout-policy outer when loaded before dsh-secret-redact', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'dsh-secret-redact-order-'));
  const workspace = join(root, 'workspace');
  const sessionsDir = join(root, 'sessions');
  const vaultDir = join(root, 'vault');
  mkdirSync(workspace, { recursive: true });
  mkdirSync(sessionsDir, { recursive: true });
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const ctx = new Context();
  t.after(() => ctx.fiber.dispose());
  ctx.baseUrl = `${pathToFileURL(root).href}/`;

  const modules = new Map<string, unknown>([
    ['llm', LlmRuntime],
    ['session', SessionStore],
    ['session-data', SessionData],
    ['session-persistence-jsonl', SessionPersistenceJsonl],
    ['session-projection', SessionProjectionRegistry],
    ['agent', AgentRegistry],
    ['agent-loop', AgentLoop],
    ['system-prompt', SystemPrompt],
    ['tools', ToolRuntime],
    ['fs-local', FileSystem],
    ['subprocess-local', SubprocessLocal],
    ['sandbox-local', SandboxLocal],
    ['sandbox-policy', SandboxPolicy],
    ['working-directory', WorkingDirectory],
    ['shell-env', ShellEnv],
    ['bash-local', BashLocal],
    ['native-tool-registry', NativeToolRegistry],
    ['tool-bash', ToolBash],
    ['tool-fs', ToolFs],
    ['timeout-policy', TimeoutPolicy],
    ['session-checkpoint-policy', SessionCheckpointPolicy],
    [plugin.name, plugin],
  ]);

  const cordisYaml = [
    '- id: llm',
    '  name: llm',
    '- id: session',
    '  name: session',
    '- id: session-data',
    '  name: session-data',
    '- id: session-persistence-jsonl',
    '  name: session-persistence-jsonl',
    '  config:',
    `    root: ${JSON.stringify(sessionsDir)}`,
    '    compression: none',
    '- id: session-projection',
    '  name: session-projection',
    '- id: agent',
    '  name: agent',
    '- id: agent-loop',
    '  name: agent-loop',
    '- id: system-prompt',
    '  name: system-prompt',
    '  config:',
    '    includeHarnessIdentity: false',
    '    personaPrefix: ""',
    '- id: tools',
    '  name: tools',
    '- id: fs-local',
    '  name: fs-local',
    '  config:',
    `    cwd: ${JSON.stringify(workspace)}`,
    '- id: subprocess-local',
    '  name: subprocess-local',
    '- id: sandbox-local',
    '  name: sandbox-local',
    '- id: sandbox-policy',
    '  name: sandbox-policy',
    '  config:',
    '    mode: danger-full-access',
    '- id: working-directory',
    '  name: working-directory',
    '  config:',
    `    cwd: ${JSON.stringify(workspace)}`,
    '- id: shell-env',
    '  name: shell-env',
    '- id: bash-local',
    '  name: bash-local',
    '  config:',
    `    cwd: ${JSON.stringify(workspace)}`,
    '- id: native-tool-registry',
    '  name: native-tool-registry',
    '- id: tool-bash',
    '  name: tool-bash',
    '  config:',
    '    enableRunInBackground: false',
    '- id: tool-fs',
    '  name: tool-fs',
    '  config:',
    '    applyPatch: false',
    '- id: timeout-policy',
    '  name: timeout-policy',
    '- id: session-checkpoint-policy',
    '  name: session-checkpoint-policy',
    `- id: redact`,
    `  name: ${plugin.name}`,
    '  config:',
    `    vaultDir: ${JSON.stringify(vaultDir)}`,
  ].join('\n');

  const configPath = join(root, 'cordis.yml');
  writeFileSync(configPath, cordisYaml + '\n');

  await ctx.plugin(Loader);
  ctx.loader.builtins.include = Include;
  ctx.loader.internal = {
    version: 'v2',
    async import(specifier: string) {
      return modules.get(specifier);
    },
  };
  await ctx.loader.create({
    name: 'cordis:include',
    config: { path: pathToFileURL(configPath).href },
  });
  await ctx.loader.await();

  const secret = synthSecret('ord_');
  const cfgPath = join(workspace, 'order-cfg.json');
  writeFileSync(cfgPath, JSON.stringify({ apiKey: secret }));

  let observedCommand = '';
  const trace: string[] = [];

  const adapter = new ScriptedMockAdapter([
    () => toolCallResponse('ord-r1', 'read', { file_path: cfgPath }),
    (req) => {
      const m = new RegExp(HANDLE_PATTERN.source).exec(JSON.stringify(req.messages));
      assert.ok(m, 'expected handle from read');
      return toolCallResponse('ord-b1', 'bash', {
        description: 'Run fast restored bash',
        command: `echo ${m[0]}`,
      });
    },
    () => textResponse('done'),
  ]);
  ctx.llm.registerAdapter(['mock'], adapter);

  const agent = await ctx.agentLoop.create(
    SessionId('order-agent'),
    { provider: 'mock', model: 'mock' },
    { cwd: workspace },
  );

  // Scope-shadow `bash` with a declarative timeoutMs so we can verify both checkpoint flush
  // ordering before restored execution AND timeout-policy enforcing timeoutMs on the outside.
  let slowMode = false;
  agent.ctx.tools.register(defineTool({
    name: 'bash',
    description: 'Test bash with timeoutMs',
    timeoutMs: 60,
    parameters: {
      description: { type: 'string', required: true },
      command: { type: 'string', required: true },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, val) => [{ type: 'text', text: String(val) }],
    },
    async execute(args: { command: string }, exec) {
      trace.push('bash-body-start');
      observedCommand = args.command;
      if (slowMode) {
        await new Promise<void>((resolve) => {
          if (exec.signal.aborted) {
            resolve();
            return;
          }
          const timer = setTimeout(resolve, 500);
          exec.signal.addEventListener('abort', () => {
            clearTimeout(timer);
            resolve();
          }, { once: true });
        });
      }
      return 'ok';
    },
  }));

  ctx.on('tools/pre-execute', async (exec, next) => {
    trace.push(`pre:${exec.name}`);
    return next();
  });
  ctx.on('session/flush', () => {
    trace.push('session/flush');
  });
  ctx.on('tools/result', (exec) => {
    trace.push(`result:${exec.name}`);
  });

  agent.followup(createUserMessage({
    content: [{ type: 'text', text: 'Read and run bash' }],
    source: { kind: 'user' },
  }));
  await waitForIdle(ctx, agent);

  assert.equal(observedCommand, `echo ${secret}`, 'restored bash body must receive original secret');
  const preBashIdx = trace.indexOf('pre:bash');
  const flushAfterPreIdx = trace.indexOf('session/flush', preBashIdx);
  const bodyStartIdx = trace.indexOf('bash-body-start');
  assert.ok(preBashIdx >= 0, `expected pre:bash in trace: ${trace.join(', ')}`);
  assert.ok(flushAfterPreIdx > preBashIdx, `expected session/flush after pre:bash: ${trace.join(', ')}`);
  assert.ok(bodyStartIdx > flushAfterPreIdx, `expected session/flush before restored bash body: ${trace.join(', ')}`);

  // Verify timeout-policy stays on the outside when dsh-secret-redact restores a handle
  const match = new RegExp(HANDLE_PATTERN.source).exec(JSON.stringify(adapter.requests[1]));
  assert.ok(match);
  slowMode = true;
  const timedOutRes = await executeModelToolFixture(ctx, {
    callId: ToolCallId('ord-b-timeout'),
    name: 'bash',
    arguments: {
      description: 'Slow restored bash',
      command: `echo ${match[0]}`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(timedOutRes.isError, true);
  assert.equal(timedOutRes.error.info?.code, TimeoutPolicy.TOOL_TIMEOUT);
});
