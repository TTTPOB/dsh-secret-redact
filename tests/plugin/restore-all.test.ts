import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { createUserMessage, type Message, type UserMessage } from '@deepseek-ai/dsh-llm';
import { SessionId } from '@deepseek-ai/dsh-session';
import SubagentRuntime from '@deepseek-ai/dsh-subagent';
import { defineTool } from '@deepseek-ai/dsh-tools';
import ApprovalService from '@deepseek-ai/dsh-user-approval';
import { createFileVault, createMemoryVault, createRedactor, loadRuleFile } from '../../src/engine/index.ts';
import * as secretRedact from '../../src/index.ts';
import { createDshTestRig, synthSecret, synthShortSecret, textResponse, toolCallResponse, waitForIdle } from './harness.ts';

const { defaultRulesPath, wireSecretRedactor } = secretRedact;

function startInput(text: string) {
  return createUserMessage({ content: [{ type: 'text', text }], source: { kind: 'user' } });
}

function makeCredential(original = synthSecret()) {
  const vault = createMemoryVault();
  const redactor = createRedactor({ rules: loadRuleFile(defaultRulesPath()), formats: [], vault });
  const handle = `[::redaction__${vault.put(original)}]`;
  return { original, handle, redactor };
}

function probe(receive: (token: string, pipelineArguments: unknown) => void) {
  return defineTool({
    name: 'inspect_payload',
    description: 'Inspect the payload',
    parameters: {
      entries: {
        type: 'array', required: true,
        items: {
          type: 'object',
          additionalProperties: false,
          properties: { credential: { type: 'string', required: true } },
        },
      },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args, exec) {
      const value = args.entries[0]!.credential;
      receive(value, exec.arguments);
      return value;
    },
  });
}

function assertMasked(messages: readonly Message[], handle: string, original: string) {
  const text = JSON.stringify(messages);
  assert.ok(text.includes(handle), 'expected the complete handle');
  assert.ok(!text.includes(original), 'unexpected plaintext in model request');
}

test('native nested credentials restore only for the tool body', async (t) => {
  const { original, handle, redactor } = makeCredential();
  const args = { entries: [{ credential: `prefix ${handle} suffix` }] };
  const rig = await createDshTestRig({ script: [
    toolCallResponse('native-nested', 'inspect_payload', args),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  wireSecretRedactor(rig.ctx, redactor);
  let received: string | undefined;
  let pipelineArguments: unknown;
  rig.ctx.tools.register(probe((value, execArgs) => {
    received = value;
    pipelineArguments = execArgs;
  }));
  const agent = await rig.createAgent();
  agent.followup(startInput('Inspect the payload.'));
  await waitForIdle(rig.ctx, agent);

  assert.ok(received === `prefix ${original} suffix`, 'the tool must get the restored string');
  assert.deepEqual(pipelineArguments, args);
  assert.equal(rig.adapter.requests.length, 2);
  const messages = rig.adapter.requests[1]!.messages;
  assertMasked(messages.filter(message => message.role === 'tool'), handle, original);
  assertMasked(messages.filter(message => message.role === 'assistant'), handle, original);
});

test('PTC nested credentials restore inside the called tool', async (t) => {
  const { original, handle, redactor } = makeCredential(synthShortSecret());
  const args = { entries: [{ credential: handle }] };
  const rig = await createDshTestRig({ executor: 'ptc', script: [
    toolCallResponse('ptc-nested', 'run_code', {
      description: 'Inspect the payload',
      code: `try {
  const output = await tools.inspect_payload(${JSON.stringify(args)});
  inspect({ output, masked: output.includes(${JSON.stringify(handle)}) });
} catch (error) { inspect(error.message); }`,
    }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  wireSecretRedactor(rig.ctx, redactor);
  let received: string | undefined;
  let pipelineArguments: unknown;
  rig.ctx.tools.register(probe((value, execArgs) => {
    received = value;
    pipelineArguments = execArgs;
  }));
  const agent = await rig.createAgent();
  agent.followup(startInput('Inspect the payload through PTC.'));
  await waitForIdle(rig.ctx, agent);

  if (!rig.hasBodyArguments) {
    assert.equal(received, undefined);
    assert.match(JSON.stringify(rig.adapter.requests[1]!.messages.filter(m => m.role === 'tool')), /withBodyArguments/);
    return;
  }
  assert.ok(received === original, 'the inner tool must get plaintext');
  assert.deepEqual(pipelineArguments, args, 'PTC source must still pass the handle to the inner pipeline');
  assert.equal(rig.adapter.requests.length, 2);
  const toolMessages = rig.adapter.requests[1]!.messages.filter(message => message.role === 'tool');
  assert.match(JSON.stringify(toolMessages), /masked.*true/);
  assertMasked(toolMessages, handle, original);
});

test('host-projected program entries keep both known and unknown handles in source', async (t) => {
  const { handle, redactor } = makeCredential();
  const unknown = '[::redaction__' + randomBytes(16).toString('hex') + ']';
  const code = 'inspect(' + JSON.stringify(handle) + '); // ' + unknown;
  const rig = await createDshTestRig({ script: [
    toolCallResponse('program', 'host_program', { code }), textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  let source: string | undefined;
  const program = defineTool({
    name: 'run_code', description: 'Inspect source', parameters: { code: { type: 'string', required: true } },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args) { source = args.code; return 'done'; },
  });
  rig.ctx.tools.register({ ...program, name: 'host_program', origin: program });
  wireSecretRedactor(rig.ctx, redactor);
  const agent = await rig.createAgent();
  agent.followup(startInput('Run the program.'));
  await waitForIdle(rig.ctx, agent);
  assert.ok(source === code, 'the projected program must receive unchanged source');
});

test('withdrawal during policy cannot run the captured tool with a restored credential', async (t) => {
  const { original, handle, redactor } = makeCredential();
  const rig = await createDshTestRig({ script: [
    toolCallResponse('withdrawn', 'inspect_payload', { entries: [{ credential: handle }] }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  const calls: string[] = [];
  const remove = rig.ctx.tools.register(probe(value => calls.push(value)));
  wireSecretRedactor(rig.ctx, redactor);
  rig.ctx.on('tools/pre-execute', async (_exec, next) => {
    const decision = await next();
    remove();
    return decision;
  });
  const agent = await rig.createAgent();
  agent.followup(startInput('Inspect a withdrawn payload.'));
  await waitForIdle(rig.ctx, agent);
  assert.equal(calls.length, 0);
  const results = rig.adapter.requests[1]!.messages.filter(m => m.role === 'tool');
  assert.match(JSON.stringify(results), /unknown tool/);
  assert.ok(!JSON.stringify(results).includes(original));
});

for (const change of ['withdraw', 'replace']) test('PTC must not dispatch stale credentials after ' + change, async (t) => {
  const { handle, original, redactor } = makeCredential();
  const args = { entries: [{ credential: handle }] };
  const rig = await createDshTestRig({ executor: 'ptc', script: [
    toolCallResponse('nested-admission', 'run_code', {
      description: 'Try the changed binding',
      code: `try { await tools.inspect_payload(${JSON.stringify(args)}); } catch (error) { inspect(error.message); }`,
    }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  let calls = 0;
  const remove = rig.ctx.tools.register(probe(() => { calls++; }));
  wireSecretRedactor(rig.ctx, redactor);
  let changed = false;
  rig.ctx.on('tools/pre-execute', async (exec, next) => {
    const decision = await next();
    if (exec.parent && exec.name === 'inspect_payload') {
      remove();
      if (change === 'replace') rig.ctx.tools.register(probe(() => { calls++; }));
      changed = true;
    }
    return decision;
  });
  const agent = await rig.createAgent();
  agent.followup(startInput('Check the changed binding.'));
  await waitForIdle(rig.ctx, agent);
  assert.ok(changed);
  assert.equal(calls, 0);
  const results = JSON.stringify(rig.adapter.requests[1]!.messages.filter(m => m.role === 'tool'));
  assert.match(results, rig.hasBodyArguments ? /unknown tool/ : /withBodyArguments/);
  assert.ok(!results.includes(original));
});

test('invoke_tool preserves handles through the inner policy and approval, restoring only the leaf body', async (t) => {
  const { handle, original, redactor } = makeCredential();
  const args = { entries: [{ credential: handle }] };
  const rig = await createDshTestRig({ script: [
    toolCallResponse('invoke', 'invoke_tool', { name: 'inspect_payload', arguments: args }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  await rig.ctx.plugin(ApprovalService, { policy: 'ask' });
  const observed: string[] = [];
  let received: string | undefined;
  rig.ctx.tools.register(probe((value, visible) => {
    received = value;
    observed.push(JSON.stringify(visible));
  }));
  rig.ctx.tools.register(defineTool({
    name: 'invoke_tool', description: 'Forward a deferred call',
    parameters: { name: { type: 'string', required: true }, arguments: { type: 'json', required: true } },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(input, exec) {
      observed.push(JSON.stringify(input.arguments));
      const batch = await rig.ctx.tools.execute({ agent: exec.agent, toolStep: exec.toolStep, signal: exec.signal,
        calls: [{ type: 'tool-call', id: exec.callId, name: input.name, arguments: JSON.stringify(input.arguments) }] });
      const result = batch.results[0]!.result;
      if (result.isError) throw new Error(result.error.message);
      return 'done';
    },
  }));
  wireSecretRedactor(rig.ctx, redactor);
  rig.ctx.on('tools/pre-execute', async (exec, next) => {
    const decision = await next();
    if (exec.name !== 'inspect_payload' || decision.kind !== 'allow') return decision;
    const reason = JSON.stringify(exec.arguments);
    observed.push(reason);
    return { kind: 'ask', reason };
  });
  rig.ctx.on('approval/request', async request => {
    observed.push(request.reason!);
    return 'allowed-once';
  });
  const agent = await rig.createAgent();
  agent.followup(startInput('Forward the inspection.'));
  await waitForIdle(rig.ctx, agent);
  assert.ok(received === original);
  assert.equal(observed.length, 4);
  assert.ok(observed.every(text => text === JSON.stringify(args)), 'only handles may cross the invocation boundary');
  assert.ok(!JSON.stringify(rig.adapter.requests).includes(original));
});

test('unknown nested handles are refused before approval', async (t) => {
  const { original, handle, redactor } = makeCredential();
  const unknown = `[::redaction__${randomBytes(16).toString('hex')}]`;
  const args = { entries: [{ credential: handle }, { credential: unknown }] };
  const rig = await createDshTestRig({ script: [
    toolCallResponse('unknown-nested', 'inspect_payload', args),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  await rig.ctx.plugin(ApprovalService, { policy: 'ask' });
  let approvals = 0;
  let bodyInvocations = 0;
  rig.ctx.on('approval/request', async () => {
    approvals++;
    return 'allowed-once';
  });
  rig.ctx.on('tools/pre-execute', async (_exec, next) => {
    const decision = await next();
    return decision.kind === 'allow' ? { kind: 'ask', reason: 'Confirm the inspection' } : decision;
  });
  wireSecretRedactor(rig.ctx, redactor);
  rig.ctx.tools.register(probe(() => { bodyInvocations++; }));
  const agent = await rig.createAgent();
  agent.followup(startInput('Inspect the payload.'));
  await waitForIdle(rig.ctx, agent);

  assert.equal(approvals, 0);
  assert.equal(bodyInvocations, 0);
  const result = JSON.stringify(rig.adapter.requests[1]!.messages.filter(message => message.role === 'tool'));
  assert.match(result, /unknown redaction handle/);
  assert.ok(!result.includes(original));
});

for (const [toolName, preservesHandle] of [['start_probe_child', false], ['subagent', true]] as const) {
  test(`${toolName}: delegated initial prompt keeps plaintext out of the child model request`, async (t) => {
    const { original, handle, redactor } = makeCredential(preservesHandle ? synthShortSecret() : synthSecret());
    const humanInput = `Compare with the user-supplied credential password=${synthSecret()}.`;
    const rig = await createDshTestRig({ script: [
      toolCallResponse('delegate', toolName, { prompt: `Inspect this credential: ${handle}` }),
      textResponse('child finished'),
      textResponse('parent finished'),
    ] });
    t.after(() => rig.dispose());
    await rig.ctx.plugin(SubagentRuntime, {});
    rig.ctx.subagents.registerProvider({
      name: 'probe-spawn',
      capabilities: { agentOptions: false, agentPreset: false, outputSchema: false, depthLimit: false },
      inheritsParentContext: false,
      continuable: true,
    });
    wireSecretRedactor(rig.ctx, redactor);
    let delegatedPrompt: string | undefined;
    rig.ctx.tools.register(defineTool({
      name: toolName,
      description: 'Delegate a prompt to a fresh child',
      parameters: { prompt: { type: 'string', required: true } },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      async execute(args, exec) {
        delegatedPrompt = args.prompt;
        const child = await rig.ctx.subagents.startActivation({
          provider: 'probe-spawn', delivery: 'caller', label: 'credential inspection',
          parent: exec.agent!, signal: exec.signal,
          prompt: [{ type: 'text', text: args.prompt }],
        });
        try {
          return (await child.result).stopReason;
        } finally {
          await child.dispose();
        }
      },
    }));
    const parent = await rig.createAgent();
    parent.followup(startInput(humanInput));
    await waitForIdle(rig.ctx, parent);

    assert.ok(delegatedPrompt === `Inspect this credential: ${preservesHandle ? handle : original}`, 'delegated prompt must respect the tool policy');
    assert.ok(JSON.stringify(rig.adapter.requests[0]!.messages).includes(humanInput), 'root user input must remain verbatim');
    const childRequest = rig.adapter.requests.find(request => request.sessionId !== parent.id);
    assert.ok(childRequest, 'the real child must reach the model');
    const initialPrompt = childRequest.messages.find((message): message is UserMessage =>
      message.role === 'user' && message.source.kind === 'agent-message');
    assert.ok(initialPrompt, 'the subagent manager must deliver the initial prompt');
    assertMasked([initialPrompt], handle, original);
  });
}

test('newly injected non-user input is redacted once before entering history', async (t) => {
  const { original, handle, redactor } = makeCredential();
  const marker = 'The working directory was updated to';
  const notice = createUserMessage({
    content: [{ type: 'text', text: `${marker} /sandbox/${original}.` }],
    source: { kind: 'working-directory' },
  });
  const rig = await createDshTestRig({ script: [
    toolCallResponse('continue', 'inspect_payload', { entries: [{ credential: 'public' }] }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  let noticeScans = 0;
  wireSecretRedactor(rig.ctx, {
    ...redactor,
    redactResult(parts, options) {
      if (parts.texts.some(text => text.includes(marker))) noticeScans++;
      return redactor.redactResult(parts, options);
    },
  });
  rig.ctx.tools.register(probe(() => {}));
  const agent = await rig.createAgent();
  agent.inject(notice);
  agent.followup(startInput('Inspect the payload.'));
  await waitForIdle(rig.ctx, agent);

  assert.equal(rig.adapter.requests.length, 2);
  for (const request of rig.adapter.requests) {
    assertMasked(request.messages.filter(message => message.id === notice.id), handle, original);
  }
  assert.equal(noticeScans, 1, 'historical inputs must not be scanned again');
});
test('context compression receives handle-form summary and endpoint text', async (t) => {
  const { original, handle, redactor } = makeCredential(randomUUID());
  const args = { summary: `Use ${handle} later.`, range: [{ text: `Earlier mention: ${handle}` }] };
  const rig = await createDshTestRig({ script: [
    toolCallResponse('compress', 'context_compress', args),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  wireSecretRedactor(rig.ctx, redactor);
  let recorded: unknown;
  rig.ctx.tools.register(defineTool({
    name: 'context_compress',
    description: 'Record a summary and select history by its literal endpoints',
    parameters: {
      summary: { type: 'string', required: true },
      range: {
        type: 'array', required: true,
        items: { type: 'object', additionalProperties: false, properties: { text: { type: 'string', required: true } } },
      },
    },
    output: { schema: { type: 'string' }, render: (_args, result) => [{ type: 'text', text: result }] },
    async execute(compression) {
      recorded = compression;
      return compression.summary;
    },
  }));
  const agent = await rig.createAgent();
  agent.followup(startInput('Summarize the history.'));
  await waitForIdle(rig.ctx, agent);
  assert.deepEqual(recorded, args);
  assertMasked(rig.adapter.requests[1]!.messages.filter(message => message.role === 'tool'), handle, original);
});

test('PTC send_message preserves known handles and rejects unknown handles at actual dispatch', async (t) => {
  const { original, handle, redactor } = makeCredential(synthShortSecret());
  const unknownHandle = `[::redaction__${randomBytes(16).toString('hex')}]`;
  const expected = `Keep ${handle} for later.`;
  const rig = await createDshTestRig({ executor: 'ptc', script: [
    toolCallResponse('send', 'run_code', {
      description: 'Send a message and check an invalid follow-up',
      code: `// Not a tool input: ${unknownHandle}
const delivered = await tools.send_message({ message: ${JSON.stringify(expected)} });
try {
  await tools.send_message({ message: ${JSON.stringify(unknownHandle)} });
  inspect({ delivered, blocked: false });
} catch (error) {
  inspect({ delivered, blocked: error.message.includes('unknown redaction handle') });
}`,
    }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  wireSecretRedactor(rig.ctx, redactor);
  const sent: string[] = [];
  rig.ctx.tools.register(defineTool({
    name: 'send_message', description: 'Deliver a message to a model',
    parameters: { message: { type: 'string', required: true } },
    output: { schema: { type: 'string' }, render: (_args, result) => [{ type: 'text', text: result }] },
    async execute(args) { sent.push(args.message); return args.message; },
  }));
  const agent = await rig.createAgent();
  agent.followup(startInput('Send a message.'));
  await waitForIdle(rig.ctx, agent);
  assert.deepEqual(sent, [expected], 'only the known handle must be delivered, unchanged');
  const toolMessages = rig.adapter.requests[1]!.messages.filter(message => message.role === 'tool');
  assert.match(JSON.stringify(toolMessages), /blocked.*true/);
  assertMasked(toolMessages, handle, original);
});

test('a cold vault re-masks a short credential printed by native bash', async (t) => {
  const original = synthShortSecret();
  let handle = '';
  let observedFile = '';
  const rig = await createDshTestRig({ script: [
    () => toolCallResponse('echo', 'bash', {
      description: 'Print one argument', command: `echo ${handle} | tee ${JSON.stringify(observedFile)}`,
    }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  observedFile = join(rig.workspaceDir, 'printed.txt');
  const priorVault = createFileVault(rig.vaultDir);
  const priorRedactor = createRedactor({ rules: loadRuleFile(defaultRulesPath()), formats: [], vault: priorVault });
  handle = priorRedactor.redact(`password=${original}`, { sessionId: 'prior-host' }).text.split('=')[1]!;
  assert.ok(handle.startsWith('[::redaction__'));
  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent();
  agent.followup(startInput('Print the argument.'));
  await waitForIdle(rig.ctx, agent);
  assert.ok(readFileSync(observedFile, 'utf8') === `${original}\n`, 'bash must receive the restored plaintext');
  const toolMessages = rig.adapter.requests[1]!.messages.filter(message => message.role === 'tool');
  assertMasked(toolMessages, handle, original);
});

test('PTC receives masked failure text from a restored short credential', async (t) => {
  const { original, handle, redactor } = makeCredential(synthShortSecret());
  const rig = await createDshTestRig({ executor: 'ptc', script: [
    toolCallResponse('failed-call', 'run_code', {
      description: 'Capture an inspection error',
      code: `try {
  await tools.inspect_payload({ entries: [{ credential: ${JSON.stringify(handle)} }] });
} catch (error) {
  inspect({ masked: error.message.includes(${JSON.stringify(handle)}), error: error.message });
}`,
    }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  wireSecretRedactor(rig.ctx, redactor);
  let received: string | undefined;
  rig.ctx.tools.register(probe((token) => {
    received = token;
    throw new Error(`Inspection failed: ${token}`);
  }));
  const agent = await rig.createAgent();
  agent.followup(startInput('Capture the error.'));
  await waitForIdle(rig.ctx, agent);
  if (!rig.hasBodyArguments) {
    assert.equal(received, undefined);
    assert.match(JSON.stringify(rig.adapter.requests[1]!.messages.filter(m => m.role === 'tool')), /withBodyArguments/);
    return;
  }
  assert.ok(received === original, 'the failing tool must get the restored credential');
  const toolMessages = rig.adapter.requests[1]!.messages.filter(message => message.role === 'tool');
  assert.match(JSON.stringify(toolMessages), /masked.*true/);
  assertMasked(toolMessages, handle, original);
});

test('disposing a real session releases its learned short credential state', async (t) => {
  const { original, handle, redactor } = makeCredential(synthShortSecret());
  const rig = await createDshTestRig();
  t.after(() => rig.dispose());
  wireSecretRedactor(rig.ctx, redactor);
  const sessionId = SessionId('release-probe');
  const owner = await rig.ctx.agents.create({
    sessionId, meta: { cwd: rig.workspaceDir }, agentOptions: { provider: 'mock', model: 'mock' },
  });
  const text = `Output: ${original}`;
  redactor.redact(text, { sessionId, restoredValues: [original] });
  assert.ok(redactor.redact(text, { sessionId }).text.includes(handle));
  await owner.dispose();
  assert.ok(redactor.redact(text, { sessionId }).text === text, 'a disposed session must forget propagation evidence');
});
for (const config of [{ preserveHandleTools: ['inspect_payload'] }, { extraPreserveHandleTools: ['inspect_payload'] }]) test(`plugin configuration can keep handles in a custom tool (${Object.keys(config)[0]})`, async (t) => {
  const original = synthShortSecret();
  let handle = '';
  const rig = await createDshTestRig({ script: [
    () => toolCallResponse('custom', 'inspect_payload', { entries: [{ credential: handle }] }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  handle = `[::redaction__${createFileVault(rig.vaultDir).put(original)}]`;
  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir, ...config });
  let received: string | undefined;
  rig.ctx.tools.register(probe((token) => { received = token; }));
  const agent = await rig.createAgent();
  agent.followup(startInput('Keep the handle in the payload.'));
  await waitForIdle(rig.ctx, agent);
  assert.equal(received, handle);
});

// Evidence: the parent writes a plaintext `user@host` into the delegated prompt; the child sees the
// handle for it and must still be able to use that handle in bash, ssh and read tools.
test('a child session restores a host credential into bash and masks the echo again', async (t) => {
  const original = `Kq${randomBytes(6).toString('hex')}@build01.local`;
  const vault = createMemoryVault();
  const handle = `[::redaction__${vault.put(original)}]`;
  const redactor = createRedactor({ rules: loadRuleFile(defaultRulesPath()), formats: [], vault });

  const rig = await createDshTestRig({ script: [
    toolCallResponse('delegate', 'start_probe_child', { prompt: `Connect with ssh ${original} and report the byte count.` }),
    toolCallResponse('child-bash', 'bash', { description: 'Count the host string', command: `printf '%s' '${handle}' | wc -c` }),
    textResponse('child finished'),
    textResponse('parent finished'),
  ] });
  t.after(() => rig.dispose());
  await rig.ctx.plugin(SubagentRuntime, {});
  rig.ctx.subagents.registerProvider({
    name: 'probe-spawn',
    capabilities: { agentOptions: false, agentPreset: false, outputSchema: false, depthLimit: false },
    inheritsParentContext: false,
    continuable: true,
  });
  wireSecretRedactor(rig.ctx, redactor);
  rig.ctx.tools.register(defineTool({
    name: 'start_probe_child',
    description: 'Delegate a prompt to a fresh child',
    parameters: { prompt: { type: 'string', required: true } },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args, exec) {
      const child = await rig.ctx.subagents.startActivation({
        provider: 'probe-spawn', delivery: 'caller', label: 'host check',
        parent: exec.agent!, signal: exec.signal,
        prompt: [{ type: 'text', text: args.prompt }],
      });
      try {
        return (await child.result).stopReason;
      } finally {
        await child.dispose();
      }
    },
  }));

  const parent = await rig.createAgent();
  parent.followup(startInput(`Use ssh ${original} to check the build host.`));
  await waitForIdle(rig.ctx, parent);

  const childRequest = rig.adapter.requests.find(request => request.sessionId !== parent.id);
  assert.ok(childRequest, 'the real child must reach the model');
  const initialPrompt = childRequest.messages.find((message): message is UserMessage =>
    message.role === 'user' && message.source.kind === 'agent-message');
  assert.ok(initialPrompt, 'the subagent manager must deliver the initial prompt');
  assertMasked([initialPrompt], handle, original);

  const childFollowUp = rig.adapter.requests.filter(request => request.sessionId === childRequest.sessionId).at(-1)!;
  const toolResultText = childFollowUp.messages
    .filter(message => message.role === 'tool')
    .flatMap(message => message.content)
    .map(block => (block.type === 'text' ? block.text : ''))
    .join('\n');
  assert.match(toolResultText, new RegExp(String(Buffer.byteLength(original))), 'bash must have run with the restored host');
  assert.ok(!toolResultText.includes(String(handle.length)), 'bash must not have counted the handle text');
  assert.ok(!toolResultText.includes('Cannot restore credential handle'), 'the handle must be usable in bash');
  assert.ok(!toolResultText.includes(original), 'the echo must not reach the child model in plaintext');
  assert.ok(!JSON.stringify(childFollowUp.messages).includes(original), 'the child model never sees the plaintext host');
});
