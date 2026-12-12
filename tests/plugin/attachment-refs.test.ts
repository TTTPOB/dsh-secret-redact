import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { defineTool } from '@deepseek-ai/dsh-tools';
import { createMemoryVault, createRedactor, loadRuleFile } from '../../src/engine/index.ts';
import * as secretRedact from '../../src/index.ts';
import { createDshTestRig, textResponse, toolCallResponse, waitForIdle } from './harness.ts';

const { defaultRulesPath, wireSecretRedactor } = secretRedact;

const IMAGE_REF_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    attachmentId: { type: 'string', required: true },
    mediaType: { type: 'string', required: true },
    bytes: { type: 'number', required: true },
    width: { type: 'number', required: true },
    height: { type: 'number', required: true },
  },
};

/**
 * A digest that an earlier session already stored in the vault. Propagation used to
 * rewrite the same hex inside an attachment reference, which made the Host reject the
 * next model request with INVALID_ATTACHMENT_REF.
 */
function attachmentFixture() {
  const digest = randomBytes(32).toString('hex');
  const vault = createMemoryVault();
  vault.put(digest);
  const redactor = createRedactor({
    rules: loadRuleFile(defaultRulesPath()),
    formats: [],
    vault,
  });
  const attachmentId = `sha256:${digest}`;
  const objectPath = `/home/u/.dsh/attachments/v1/objects/${digest.slice(0, 2)}/${digest}`;
  const register = (rig: Awaited<ReturnType<typeof createDshTestRig>>) => {
    rig.ctx.tools.register(defineTool({
      name: 'read_probe_image',
      description: 'Read a probe image',
      parameters: { file_path: { type: 'string', required: true } },
      output: {
        schema: {
          type: 'object',
          additionalProperties: false,
          properties: { path: { type: 'string', required: true }, image: IMAGE_REF_SCHEMA },
        },
        render: (_args, value) => [{ type: 'text', text: `read ${value.path} ref=${value.image.attachmentId}` }],
      },
      async execute() {
        return {
          path: objectPath,
          image: { attachmentId, mediaType: 'image/png', bytes: 8, width: 2, height: 2 },
        };
      },
    }));
  };
  return { digest, attachmentId, objectPath, redactor, register };
}

test('native tool output keeps an attachment reference and its object path verbatim', async (t) => {
  const { digest, attachmentId, objectPath, redactor, register } = attachmentFixture();
  const rig = await createDshTestRig({ script: [
    toolCallResponse('att-native', 'read_probe_image', { file_path: objectPath }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  wireSecretRedactor(rig.ctx, redactor);
  register(rig);
  const agent = await rig.createAgent();
  agent.followup({ content: [{ type: 'text', text: 'Read the probe image.' }], source: { kind: 'user' } } as never);
  await waitForIdle(rig.ctx, agent);

  const toolMessages = JSON.stringify(rig.adapter.requests[1]!.messages.filter(m => m.role === 'tool'));
  assert.ok(toolMessages.includes(attachmentId), 'the attachment reference must survive');
  assert.ok(toolMessages.includes(objectPath), 'the attachment object path must survive');
  assert.ok(!toolMessages.includes('[::redaction__'), 'no handle may split the digest');
  assert.ok(!toolMessages.includes(`[::redaction__${digest}`));
});

test('PTC inner attachment reference reaches the program unmodified', async (t) => {
  const { digest, attachmentId, objectPath, redactor, register } = attachmentFixture();
  const code = `const r = await tools.read_probe_image({ file_path: ${JSON.stringify(objectPath)} });
inspect({ refKept: r.image.attachmentId === ${JSON.stringify(attachmentId)}, pathKept: r.path === ${JSON.stringify(objectPath)} });`;
  const rig = await createDshTestRig({ executor: 'ptc', script: [
    toolCallResponse('att-ptc', 'run_code', { description: 'Read a probe image', code }),
    textResponse('done'),
  ] });
  t.after(() => rig.dispose());
  wireSecretRedactor(rig.ctx, redactor);
  register(rig);
  const agent = await rig.createAgent();
  agent.followup({ content: [{ type: 'text', text: 'Read the probe image through PTC.' }], source: { kind: 'user' } } as never);
  await waitForIdle(rig.ctx, agent);

  const toolMessages = JSON.stringify(rig.adapter.requests[1]!.messages.filter(m => m.role === 'tool'));
  assert.match(toolMessages, /refKept\W+true/, 'the inner program must see the unmodified attachment reference');
  assert.match(toolMessages, /pathKept\W+true/, 'the inner program must see the unmodified object path');
  assert.ok(!toolMessages.includes('[::redaction__'), 'no handle may split the digest');
  assert.ok(!toolMessages.includes(digest.slice(0, 16)));
});
