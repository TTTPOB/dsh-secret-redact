import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { createUserMessage, type Message, type UserMessage } from '@deepseek-ai/dsh-llm';
import SubagentRuntime from '@deepseek-ai/dsh-subagent';
import { defineTool } from '@deepseek-ai/dsh-tools';
import ApprovalService from '@deepseek-ai/dsh-user-approval';
import { createMemoryVault, createRedactor, loadRuleFile } from '../../src/engine/index.ts';
import { defaultRulesPath, wireSecretRedactor } from '../../src/index.ts';
import { createDshTestRig, synthSecret, textResponse, toolCallResponse, waitForIdle } from './harness.ts';

function startInput(text: string) {
  return createUserMessage({ content: [{ type: 'text', text }], source: { kind: 'user' } });
}

function makeCredential() {
  const original = synthSecret();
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
  const { original, handle, redactor } = makeCredential();
  const args = { entries: [{ credential: handle }] };
  const rig = await createDshTestRig({ executor: 'ptc', script: [
    toolCallResponse('ptc-nested', 'run_code', {
      description: 'Inspect the payload',
      code: `return await tools.inspect_payload(${JSON.stringify(args)});`,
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

  assert.ok(received === original, 'the inner tool must get plaintext');
  assert.deepEqual(pipelineArguments, args, 'PTC source must still pass the handle to the inner pipeline');
  assert.equal(rig.adapter.requests.length, 2);
  assertMasked(rig.adapter.requests[1]!.messages.filter(message => message.role === 'tool'), handle, original);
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

test('delegated initial user prompt is redacted before the child model request', async (t) => {
  const { original, handle, redactor } = makeCredential();
  const humanInput = `Compare with the user-supplied credential password=${synthSecret()}.`;
  const rig = await createDshTestRig({ script: [
    toolCallResponse('delegate', 'start_probe_child', { prompt: `Inspect this credential: ${handle}` }),
    textResponse('child finished'),
    textResponse('parent finished'),
  ] });
  t.after(() => rig.dispose());
  await rig.ctx.plugin(SubagentRuntime, {});
  rig.ctx.subagents.registerProvider({
    name: 'probe-spawn',
    capabilities: { agentOptions: false, agentPreset: false, outputSchema: false, depthLimit: false },
    inheritsParentContext: false,
    async prepareContinuable() { return {}; },
  });
  wireSecretRedactor(rig.ctx, redactor);
  let delegatedPrompt: string | undefined;
  rig.ctx.tools.register(defineTool({
    name: 'start_probe_child',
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

  assert.ok(delegatedPrompt?.includes(original), 'the delegation tool must get the restored value');
  assert.ok(JSON.stringify(rig.adapter.requests[0]!.messages).includes(humanInput), 'root user input must remain verbatim');
  const childRequest = rig.adapter.requests.find(request => request.sessionId !== parent.id);
  assert.ok(childRequest, 'the real child must reach the model');
  const initialPrompt = childRequest.messages.find((message): message is UserMessage =>
    message.role === 'user' && message.source.kind === 'user');
  assert.ok(initialPrompt, 'the subagent manager must deliver the initial prompt');
  assertMasked([initialPrompt], handle, original);
});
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
