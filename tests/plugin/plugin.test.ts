import assert from 'node:assert/strict';
import { randomInt } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Context } from '@deepseek-ai/cordis';
import { createUserMessage, ToolCallId } from '@deepseek-ai/dsh-llm';
import { renderPrompt } from '@deepseek-ai/dsh-system-prompt';
import ApprovalService from '@deepseek-ai/dsh-user-approval';
import { defineTool, TOOL_ABORTED, TOOL_ABORTED_BEFORE_DISPATCH } from '@deepseek-ai/dsh-tools';
import { executeModelToolFixture, executeToolFixture } from '@deepseek-ai/dsh-tool-testkit';
import { HANDLE_PATTERN, type Redactor } from '../../src/contracts.ts';
import * as secretRedact from '../../src/index.ts';
import {
  createDshTestRig,
  synthSecret,
  synthShortSecret,
  synthUnsafeSecret,
  textResponse,
  toolCallResponse,
  waitForIdle,
} from './harness.ts';

function extractSingleHandle(text: string): string {
  const re = new RegExp(HANDLE_PATTERN.source, 'g');
  const matches = [...text.matchAll(re)].map(m => m[0]);
  assert.ok(matches.length >= 1, `expected at least one handle in:\n${text}`);
  return matches[0]!;
}

test('tool results propagate short learned credentials only in the originating session', async (t) => {
  const rig = await createDshTestRig();
  t.after(() => rig.dispose());
  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const a = await rig.createAgent('originating-session');
  const b = await rig.createAgent('independent-session');
  const secret = synthShortSecret();
  const first = join(rig.workspaceDir, 'first.json');
  const echo = join(rig.workspaceDir, 'echo.txt');
  writeFileSync(first, JSON.stringify({ password: secret }));
  writeFileSync(echo, `cached ${secret}`);
  let sequence = 0;
  const read = async (agent: typeof a, path: string) => {
    const result = await executeModelToolFixture(rig.ctx, {
      callId: ToolCallId(`session-probe-${sequence++}`), name: 'read', arguments: { file_path: path },
      agent, signal: new AbortController().signal,
    });
    assert.equal(result.isError, false);
    return result.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  };
  assert.ok(!(await read(a, first)).includes(secret));
  assert.ok(!(await read(a, echo)).includes(secret));
  assert.ok((await read(b, echo)).includes(secret));
});

test('system prompt section is injected when enabled and omitted when disabled', async (t) => {
  const rigEnabled = await createDshTestRig();
  t.after(() => rigEnabled.dispose());

  await rigEnabled.ctx.plugin(secretRedact, { vaultDir: rigEnabled.vaultDir });
  const assembledOn = await rigEnabled.ctx.systemPrompt.assemble({});
  const renderedOn = renderPrompt(assembledOn);
  assert.match(renderedOn, /# Credential redaction/);
  assert.match(renderedOn, /\[::redaction__<hex id>\]/);
  assert.match(renderedOn, /Do not try to recover a redacted value/);
  assert.match(renderedOn, /placeholder.*UPPER_SNAKE_CASE/);

  const rigDisabled = await createDshTestRig();
  t.after(() => rigDisabled.dispose());

  await rigDisabled.ctx.plugin(secretRedact, { enabled: false, vaultDir: rigDisabled.vaultDir });
  const assembledOff = await rigDisabled.ctx.systemPrompt.assemble({});
  const renderedOff = renderPrompt(assembledOff);
  assert.doesNotMatch(renderedOff, /# Credential redaction/);
});

test('config validation and default vaultDir resolution follow DSH_HOME / profileContext', async (t) => {
  assert.throws(() => secretRedact.Config({ statistical: { minLength: 0 } } as never));
  assert.throws(() => secretRedact.Config({ statistical: { maxWordyShare: 1.5 } } as never));
  assert.throws(() => secretRedact.Config({ vaultDir: '' } as never));
  const parsed = secretRedact.Config({
    enabled: true,
    statistical: { minLength: 14, maxCharsPerToken: 2.2, maxWordyShare: 0.15 },
  });
  assert.equal(parsed.enabled, true);
  assert.equal(parsed.statistical?.minLength, 14);
  assert.equal(parsed.statistical?.maxWordyShare, 0.15);

  const tmpHome = mkdtempSync(join(tmpdir(), 'dsh-home-test-'));
  t.after(() => rmSync(tmpHome, { recursive: true, force: true }));

  const ctx = new Context();
  t.after(() => ctx.fiber.dispose());

  const prevDshHome = process.env['DSH_HOME'];
  process.env['DSH_HOME'] = tmpHome;
  t.after(() => {
    if (prevDshHome === undefined) delete process.env['DSH_HOME'];
    else process.env['DSH_HOME'] = prevDshHome;
  });

  assert.equal(
    secretRedact.resolveVaultDir(ctx),
    join(tmpHome, 'plugins', 'dsh-secret-redact', 'vault'),
  );

  const profileDir = join(tmpHome, 'profile-root');
  ctx.provide('profileContext', { home: profileDir, name: 'test', dir: profileDir, installAnchor: profileDir });
  assert.equal(
    secretRedact.resolveVaultDir(ctx),
    join(profileDir, 'plugins', 'dsh-secret-redact', 'vault'),
  );
  assert.equal(
    secretRedact.resolveVaultDir(ctx, join(tmpHome, 'custom-vault')),
    join(tmpHome, 'custom-vault'),
  );
});

test('native read, wholeFiles, and spill-policy store only redacted output', async (t) => {
  const rig = await createDshTestRig({ spillThresholdTokens: 90 });
  t.after(() => rig.dispose());

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('native-spill');

  const jsonSecret = synthSecret('tok_');
  const cookieSecret = synthSecret('cookie_');
  const stderrSecret = synthSecret('err_');

  const cfgPath = join(rig.workspaceDir, 'app.json');
  writeFileSync(cfgPath, JSON.stringify({ apiToken: jsonSecret, port: 8080 }, null, 2));

  const cookiePath = join(rig.workspaceDir, '.erlang.cookie');
  writeFileSync(cookiePath, cookieSecret);

  const readJsonRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('read-json'),
    name: 'read',
    arguments: { file_path: cfgPath },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(readJsonRes.isError, false);
  const jsonText = readJsonRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!jsonText.includes(jsonSecret), 'raw secret must not appear in read output');
  assert.match(jsonText, new RegExp(`<path>${cfgPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}</path>`));
  const jsonHandle = extractSingleHandle(jsonText);

  const readCookieRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('read-cookie'),
    name: 'read',
    arguments: { file_path: cookiePath },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(readCookieRes.isError, false);
  const cookieText = readCookieRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!cookieText.includes(cookieSecret), 'wholeFiles secret must be masked');
  assert.match(cookieText, /<path>/);
  const cookieHandle = extractSingleHandle(cookieText);
  assert.notEqual(cookieHandle, jsonHandle);

  // Trigger a large stderr spill via bash; spill-policy must save redacted output
  const filler = 'log_line_padding_'.repeat(60);
  const bashRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('bash-spill'),
    name: 'bash',
    arguments: {
      description: 'Emit secret in long stderr',
      command: `printf '%s\\n' '${filler}' 'PASSWORD=${stderrSecret}' '${filler}' >&2`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(bashRes.isError, false);
  const bashText = bashRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!bashText.includes(stderrSecret), 'raw secret must not appear in spilled summary');

  // Extract the spill file path reported by spill-policy and inspect it on disk
  const spillMatch = /([^\s)\]]+\.txt)/.exec(bashText);
  assert.ok(spillMatch, `expected spill file locator in bash output:\n${bashText}`);
  const spillFilePath = spillMatch[1]!;
  const spillRaw = readFileSync(spillFilePath, 'utf8');
  assert.ok(!spillRaw.includes(stderrSecret), 'spill file written by spill-policy must already be redacted');
  assert.ok(HANDLE_PATTERN.test(spillRaw), 'spill file must contain handle');

  const readSpillRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('read-spill'),
    name: 'read',
    arguments: { file_path: spillFilePath },
    agent,
    signal: new AbortController().signal,
  });
  const readSpillText = readSpillRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!readSpillText.includes(stderrSecret));
  assert.ok(new RegExp(HANDLE_PATTERN.source).test(readSpillText));
});

test('failed tool result redacts both content and error.message; detector error withholds output', async (t) => {
  const rig = await createDshTestRig();
  t.after(() => rig.dispose());

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('error-redact');
  const errSecret = synthSecret('fail_');

  rig.ctx.tools.register(defineTool({
    name: 'boom_secret',
    description: 'Fail with a secret in error message',
    parameters: {},
    output: {
      schema: { type: 'string' },
      render: (_args, val) => [{ type: 'text', text: String(val) }],
    },
    execute() {
      return Promise.reject(new Error(`auth failed for apiKey=${errSecret}`));
    },
  }));

  const res = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('boom-1'),
    name: 'boom_secret',
    arguments: {},
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(res.isError, true);
  const rendered = res.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!rendered.includes(errSecret));
  assert.ok(!res.error.message.includes(errSecret));
  assert.ok(new RegExp(HANDLE_PATTERN.source).test(rendered));
  assert.ok(new RegExp(HANDLE_PATTERN.source).test(res.error.message));

  // Separate rig with throwing redactor verifies fail-closed withholding
  const rigThrow = await createDshTestRig();
  t.after(() => rigThrow.dispose());

  const throwingRedactor: Redactor = {
    releaseSession() {},
    redact() {
      throw new Error(`internal failure carrying ${errSecret}`);
    },
    redactResult() {
      throw new Error(`internal failure carrying ${errSecret}`);
    },
    restore(text) {
      return { value: text, unresolved: [], shellUnsafe: [] };
    },
  };
  secretRedact.wireSecretRedactor(rigThrow.ctx, throwingRedactor);
  const throwAgent = await rigThrow.createAgent('throw-agent');

  rigThrow.ctx.tools.register(defineTool({
    name: 'echo_sensitive',
    description: 'Return sensitive string',
    parameters: {},
    output: {
      schema: { type: 'string' },
      render: (_args, val) => [{ type: 'text', text: String(val) }],
    },
    execute() {
      return Promise.resolve(`TOKEN=${errSecret}`);
    },
  }));

  const withheldRes = await executeModelToolFixture(rigThrow.ctx, {
    callId: ToolCallId('withhold-1'),
    name: 'echo_sensitive',
    arguments: {},
    agent: throwAgent,
    signal: new AbortController().signal,
  });
  assert.equal(withheldRes.isError, true);
  const withheldText = withheldRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!withheldText.includes(errSecret), 'must withhold output when detector fails');
  assert.ok(!withheldRes.error.message.includes(errSecret), 'must not echo secret in error');
  assert.match(withheldText, /withheld/i);
});

test('PTC redacts inner value, caught ToolCallError, and outer run_code output while restoring inner bash/edit', async (t) => {
  const rig = await createDshTestRig({ executor: 'ptc' });
  t.after(() => rig.dispose());

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('ptc-agent');

  const secretA = synthSecret('ptc_a_');
  const secretB = synthSecret('ptc_b_');
  const secretFail = synthSecret('ptc_err_');
  const dataPath = join(rig.workspaceDir, 'ptc-cfg.json');
  const bashOutPath = join(rig.workspaceDir, 'ptc-bash-out.txt');
  writeFileSync(dataPath, JSON.stringify({ accessToken: secretA, note: 'hello' }, null, 2));

  rig.ctx.tools.register(defineTool({
    name: 'ptc_probe',
    description: 'Structured tool for PTC test',
    parameters: {
      mode: { type: 'string', required: true },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          apiKey: { type: 'string', required: true },
          count: { type: 'number', required: true },
        },
      },
      render: (_args, val) => [{ type: 'text', text: JSON.stringify(val) }],
    },
    execute(args) {
      if (args.mode === 'fail') {
        return Promise.reject(new Error(`probe failed with token=${secretFail}`));
      }
      if (args.mode === 'clean') {
        return Promise.resolve({ apiKey: '<API_KEY>', count: 42 });
      }
      if (args.mode === 'short') {
        return Promise.resolve({ apiKey: 'none', count: 1 });
      }
      return Promise.resolve({ apiKey: secretB, count: 7 });
    },
  }));

  // Track post-execute decisions to verify no-hit inner calls do not needlessly set `value`
  const ptcInnerDecisions: Array<{ name: string; hasValue: boolean }> = [];
  rig.ctx.on('tools/post-execute', async (exec, _res, next) => {
    const decision = await next();
    if (exec.parent !== undefined && exec.name === 'ptc_probe') {
      ptcInnerDecisions.push({ name: exec.name, hasValue: Object.hasOwn(decision, 'value') });
    }
    return decision;
  }, { prepend: true });

  const ptcRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('ptc-run-1'),
    name: 'run_code',
    arguments: {
      description: 'Test PTC redaction and inner restoration',
      code: `
        const cfg = await tools.read({ file_path: ${JSON.stringify(dataPath)} });
        const joined = cfg.lines.map(l => l.text).join('\\n');
        const parsed = JSON.parse(joined);
        const clean = await tools.ptc_probe({ mode: 'clean' });
        const shortHit = await tools.ptc_probe({ mode: 'short' });
        const probed = await tools.ptc_probe({ mode: 'hit' });
        let caughtMsg = '';
        try {
          await tools.ptc_probe({ mode: 'fail' });
        } catch (err) {
          caughtMsg = err.message;
        }
        try {
          await tools.bash({
            description: 'Write restored secret via PTC bash',
            command: 'printf "%s" "' + parsed.accessToken + '" > ' + ${JSON.stringify(bashOutPath)},
          });
        } catch (error) {
          inspect(error.message);
        }
        console.log('LOGGED:', parsed.accessToken, probed.apiKey, shortHit.apiKey, caughtMsg);
        inspect({
          readToken: parsed.accessToken,
          probedKey: probed.apiKey,
          shortMasked: shortHit.apiKey,
          cleanKey: clean.apiKey,
          cleanCount: clean.count,
          caughtMsg,
        });
      `,
    },
    agent,
    signal: new AbortController().signal,
  });

  assert.equal(ptcRes.isError, false);
  const ptcText = ptcRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!ptcText.includes(secretA), 'PTC outer output must not leak read secret');
  assert.ok(!ptcText.includes(secretB), 'PTC outer output must not leak probe secret');
  assert.ok(!ptcText.includes(secretFail), 'PTC outer output must not leak caught error secret');
  assert.match(ptcText, /cleanCount.*42/);
  assert.match(ptcText, /<API_KEY>/);
  assert.doesNotMatch(ptcText, /"shortMasked":\s*"none"/);
  // Verify inner bash restored the handle to the real value on disk
  if (rig.hasBodyArguments) assert.equal(readFileSync(bashOutPath, 'utf8'), secretA);
  else {
    assert.match(ptcText, /withBodyArguments/);
    assert.throws(() => readFileSync(bashOutPath), { code: 'ENOENT' });
  }
  // Verify PTC dispatch log events never recorded the raw secret
  const dispatchLogs = rig.events(agent).filter(
    e => e.type === 'tool/ptc-dispatch-start' || e.type === 'tool/ptc-dispatch',
  );
  assert.ok(dispatchLogs.length >= 1);
  for (const ev of dispatchLogs) {
    assert.ok(!JSON.stringify(ev).includes(secretA), 'PTC dispatch log must keep handle form');
  }
  // No-hit clean call should not return `value` from post-execute; short field value must hit
  assert.equal(ptcInnerDecisions[0]?.hasValue, false);
  assert.equal(ptcInnerDecisions[1]?.hasValue, true);

  // Also test uncaught error / thrown error with secret in PTC
  const ptcFailRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('ptc-run-fail'),
    name: 'run_code',
    arguments: {
      description: 'Throw secret-bearing error in PTC',
      code: `throw new Error('BOOM_SECRET=' + ${JSON.stringify(secretFail)});`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(ptcFailRes.isError, true);
  const failText = ptcFailRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!failText.includes(secretFail));
  assert.ok(!ptcFailRes.error.message.includes(secretFail));
});

test('read->edit and bash handle restoration preserve handle-form logs, approvals, guards, and cancellation', async (t) => {
  const rig = await createDshTestRig();
  t.after(() => rig.dispose());

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('restore-agent');

  const safeSecret = synthSecret('safe_');
  const unsafeSecret = synthUnsafeSecret();
  const editFile = join(rig.workspaceDir, 'service.yaml');
  const outFile = join(rig.workspaceDir, 'bash-restored.txt');

  writeFileSync(editFile, [
    'service:',
    '  port: 8080',
    `  password: "${unsafeSecret}"`,
    `  api_key: "${safeSecret}"`,
  ].join('\n'));

  // Observe pre-execute, guards, and tools/result to verify handle-form invariance
  const preExecSeen: string[] = [];
  const guardSeen: string[] = [];
  const resultExecSeen: string[] = [];
  rig.ctx.on('tools/pre-execute', async (exec, next) => {
    if (exec.name === 'bash' || exec.name === 'edit') {
      preExecSeen.push(JSON.stringify(exec.arguments));
    }
    return next();
  });
  rig.ctx.tools.guard((exec) => {
    if (exec.name === 'bash' || exec.name === 'edit') {
      guardSeen.push(JSON.stringify(exec.arguments));
    }
    return undefined;
  });
  rig.ctx.on('tools/result', (exec) => {
    if (exec.name === 'bash' || exec.name === 'edit') {
      resultExecSeen.push(JSON.stringify(exec.arguments));
    }
  });

  // 1. Read file via real read tool (records observation in fs-observation-policy)
  const readRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('r-1'),
    name: 'read',
    arguments: { file_path: editFile },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(readRes.isError, false);
  const readText = readRes.content.map(b => b.type === 'text' ? b.text : '').join('\n');
  assert.ok(!readText.includes(unsafeSecret));
  assert.ok(!readText.includes(safeSecret));

  const handles = [...readText.matchAll(new RegExp(HANDLE_PATTERN.source, 'g'))].map(m => m[0]);
  assert.equal(handles.length, 2);
  const [unsafeHandle, safeHandle] = handles as [string, string];

  // 2. Edit file using handles in both old_string (including shell-unsafe secret!) and new_string
  const editRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('e-1'),
    name: 'edit',
    arguments: {
      file_path: editFile,
      old_string: `  port: 8080\n  password: "${unsafeHandle}"\n  api_key: "${safeHandle}"`,
      new_string: `  port: 9090\n  password: "${unsafeHandle}"\n  api_key: "${safeHandle}"`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(editRes.isError, false, editRes.isError ? editRes.error.message : '');
  const editedDisk = readFileSync(editFile, 'utf8');
  assert.match(editedDisk, /port: 9090/);
  assert.ok(editedDisk.includes(unsafeSecret), 'edit must restore shell-unsafe value in file');
  assert.ok(editedDisk.includes(safeSecret), 'edit must restore safe value in file');

  // 3. Bash with SHELL_SAFE handle writes real value to disk
  const bashOk = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('b-ok'),
    name: 'bash',
    arguments: {
      description: 'Write restored key to file',
      command: `printf '%s' "${safeHandle}" > ${JSON.stringify(outFile)}`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(bashOk.isError, false, bashOk.isError ? bashOk.error.message : '');
  assert.equal(readFileSync(outFile, 'utf8'), safeSecret);

  // Verify pre-execute, guard, and tools/result saw ONLY handles, never raw secrets
  for (const snapshot of [...preExecSeen, ...guardSeen, ...resultExecSeen]) {
    assert.ok(!snapshot.includes(safeSecret), `raw safe secret leaked to pipeline observer: ${snapshot}`);
    assert.ok(!snapshot.includes(unsafeSecret), `raw unsafe secret leaked to pipeline observer: ${snapshot}`);
  }

  // 4. Bash with shell-unsafe handle must be denied without leaking raw secret
  const bashUnsafe = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('b-unsafe'),
    name: 'bash',
    arguments: {
      description: 'Attempt unsafe shell restore',
      command: `echo ${unsafeHandle}`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(bashUnsafe.isError, true);
  assert.ok(!bashUnsafe.error.message.includes(unsafeSecret), 'denial must not leak unsafe secret');
  assert.match(bashUnsafe.error.message, /shell-special|environment variable/i);

  // 5. Unresolved handle in bash and edit must be denied before execution
  const fakeHandle = '[::redaction__0000000000000000]';
  const bashUnknown = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('b-unknown'),
    name: 'bash',
    arguments: { description: 'Run with unknown handle', command: `echo ${fakeHandle}` },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(bashUnknown.isError, true);
  assert.match(bashUnknown.error.message, /unknown redaction handle/i);

  const editUnknown = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('e-unknown'),
    name: 'edit',
    arguments: { file_path: editFile, old_string: `port: 9090 ${fakeHandle}`, new_string: 'port: 9091' },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(editUnknown.isError, true);
  assert.match(editUnknown.error.message, /unknown redaction handle/i);

  // 6. Cancellation semantics preserved for restored bash execution
  const preAborted = new AbortController();
  preAborted.abort();
  const preAbortRes = await executeToolFixture(rig.ctx, {
    callId: ToolCallId('b-pre-abort'),
    name: 'bash',
    arguments: { description: 'Pre-aborted restored bash', command: `echo ${safeHandle}` },
    agent,
    signal: preAborted.signal,
  });
  assert.equal(preAbortRes.isError, true);
  assert.equal(preAbortRes.error.info?.code, TOOL_ABORTED_BEFORE_DISPATCH);

  const midAbort = new AbortController();
  setTimeout(() => midAbort.abort(), 80);
  const midAbortRes = await executeToolFixture(rig.ctx, {
    callId: ToolCallId('b-mid-abort'),
    name: 'bash',
    arguments: { description: 'Mid-flight aborted restored bash', command: `sleep 5 && echo ${safeHandle}` },
    agent,
    signal: midAbort.signal,
  });
  assert.equal(midAbortRes.isError, true);
  assert.equal(midAbortRes.error.info?.code, TOOL_ABORTED);
});

test('AgentLoop end-to-end redacts read->edit->bash, background jobs, subagent notices, and deferred contexts before MockAdapter', async (t) => {
  const secretToken = synthSecret('e2e_');
  const bgSecret = synthSecret('bg_');
  const subSecret = synthSecret('sub_');
  const ctxSecret = synthSecret('ctx_');

  let rig!: Awaited<ReturnType<typeof createDshTestRig>>;
  let targetFile = '';
  let outputCheckFile = '';

  rig = await createDshTestRig({
    script: [
      () => toolCallResponse('c1', 'read', { file_path: targetFile }),
      (req) => {
        const serialized = JSON.stringify(req.messages);
        const handle = extractSingleHandle(serialized);
        return toolCallResponse('c2', 'edit', {
          file_path: targetFile,
          old_string: `mode: dev\nsecret: "${handle}"`,
          new_string: `mode: prod\nsecret: "${handle}"`,
        });
      },
      (req) => {
        const serialized = JSON.stringify(req.messages);
        const handle = extractSingleHandle(serialized);
        return toolCallResponse('c3', 'bash', {
          description: 'Echo handle to output file and attach context',
          command: `printf '%s' "${handle}" > ${JSON.stringify(outputCheckFile)}`,
        });
      },
      () => textResponse('done'),
    ],
  });
  t.after(() => rig.dispose());

  targetFile = join(rig.workspaceDir, 'config.yaml');
  outputCheckFile = join(rig.workspaceDir, 'e2e-out.txt');
  writeFileSync(targetFile, `mode: dev\nsecret: "${secretToken}"`);

  // Attach an additionalContext carrying a secret on the bash tool call to verify pre-step redacts it
  rig.ctx.on('tools/execute', async (exec, next) => {
    const res = await next();
    if (exec.name === 'bash') {
      return {
        ...res,
        additionalContexts: [
          createUserMessage({
            content: [{ type: 'text', text: `deferred token=${ctxSecret}` }],
            source: { kind: 'user' },
          }),
        ],
      };
    }
    return res;
  });

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('e2e-agent');

  agent.followup(createUserMessage({
    content: [{ type: 'text', text: 'Update config and verify token' }],
    source: { kind: 'user' },
  }));
  await waitForIdle(rig.ctx, agent);

  assert.equal(readFileSync(outputCheckFile, 'utf8'), secretToken);
  assert.match(readFileSync(targetFile, 'utf8'), /mode: prod/);

  // Now simulate a background job completion notice (source.kind: 'tool-jobs') and
  // a subagent settlement notice (source.kind: 'subagent-settled') arriving in agent.inbox
  rig.adapter['queue'].push(textResponse('acknowledged notices'));
  agent.followup(createUserMessage({
    content: [{ type: 'text', text: `Background job finished with secret=${bgSecret}` }],
    source: { kind: 'tool-jobs', form: 'notice', summary: 'job finished' } as never,
  }));
  agent.followup(createUserMessage({
    content: [{ type: 'text', text: `Subagent closing message: api_key=${subSecret}` }],
    source: {
      kind: 'subagent-settled',
      form: 'notice',
      summary: `Background subagent worker finished.`,
      senderSessionId: agent.id,
    } as never,
  }));
  await waitForIdle(rig.ctx, agent);

  assert.ok(rig.adapter.requests.length >= 5);
  for (const req of rig.adapter.requests) {
    const dump = JSON.stringify(req);
    assert.ok(!dump.includes(secretToken), 'raw secretToken must never reach LLM adapter');
    assert.ok(!dump.includes(bgSecret), 'raw bgSecret must never reach LLM adapter');
    assert.ok(!dump.includes(subSecret), 'raw subSecret must never reach LLM adapter');
    assert.ok(!dump.includes(ctxSecret), 'raw ctxSecret must never reach LLM adapter');
  }

  // Also verify session tool/call logs kept handle form
  const toolCalls = rig.events(agent).filter(e => e.type === 'tool/call');
  assert.ok(toolCalls.length >= 3);
  for (const call of toolCalls) {
    assert.ok(!JSON.stringify(call).includes(secretToken), 'tool/call log must stay in handle form');
  }
});

test('real background job completion notice via tool-jobs is redacted before LLM sees it', async (t) => {
  const jobSecret = synthSecret('job_notice_');
  let secretFile = '';
  const rig = await createDshTestRig({
    script: [
      () => toolCallResponse('j1', 'bash', {
        description: 'Start background job reading secret file',
        command: `cat ${JSON.stringify(secretFile)}`,
        run_in_background: true,
      }),
      () => textResponse('started'),
      () => textResponse('saw completion'),
    ],
  });
  t.after(() => rig.dispose());

  secretFile = join(rig.workspaceDir, 'bg-secret.env');
  writeFileSync(secretFile, `API_KEY=${jobSecret}\n`);

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('bg-job-agent');

  agent.followup(createUserMessage({
    content: [{ type: 'text', text: 'Run background job' }],
    source: { kind: 'user' },
  }));

  // Wait until both the initial turn and the wakeup turn from job completion settle
  const deadline = Date.now() + 8000;
  while (rig.adapter.requests.length < 3 && Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 40));
  }
  await waitForIdle(rig.ctx, agent);

  assert.equal(rig.adapter.requests.length, 3, 'expected wakeup turn from background job completion');
  const thirdReqDump = JSON.stringify(rig.adapter.requests[2]);
  assert.ok(!thirdReqDump.includes(jobSecret), 'job completion notice must be redacted before reaching LLM');
  assert.ok(new RegExp(HANDLE_PATTERN.source).test(thirdReqDump), 'redacted handle must be present in completion notice');
});

test('job_output tool, agent-message relay, and approval gating on handle-form arguments work end-to-end', async (t) => {
  const jobOutSecret = synthSecret('job_out_');
  const relaySecret = synthSecret('relay_');
  const approvedSecret = synthSecret('appr_');
  const unsafeSecret = synthUnsafeSecret();

  let secretFile = '';
  let approvedFile = '';
  let outCheckFile = '';
  const approvalCalls: string[] = [];

  const rig = await createDshTestRig({
    script: [
      // Turn 1: ask-gated bash + read secret file
      () => toolCallResponse('a1', 'read', { file_path: approvedFile }),
      (req) => {
        const handle = extractSingleHandle(JSON.stringify(req.messages));
        return toolCallResponse('a2', 'bash', {
          description: 'Run approved command with handle',
          command: `printf '%s' "${handle}" > ${JSON.stringify(outCheckFile)}`,
        });
      },
      // Start background job and read via job_output
      () => toolCallResponse('a3', 'bash', {
        description: 'Start background job for job_output',
        command: `cat ${JSON.stringify(secretFile)}`,
        run_in_background: true,
      }),
      (req) => {
        const dump = JSON.stringify(req.messages);
        const jobMatch = /started background job ([^\s"\\]+)/.exec(dump);
        assert.ok(jobMatch, `expected jobId in:\n${dump}`);
        return toolCallResponse('a4', 'job_output', {
          job_id: jobMatch[1]!,
          wait: true,
        });
      },
      () => textResponse('done'),
    ],
  });
  t.after(() => rig.dispose());

  secretFile = join(rig.workspaceDir, 'job-out-secret.env');
  approvedFile = join(rig.workspaceDir, 'approved-secret.json');
  outCheckFile = join(rig.workspaceDir, 'approved-out.txt');
  writeFileSync(secretFile, `SECRET_TOKEN=${jobOutSecret}\n`);
  writeFileSync(approvedFile, JSON.stringify({ apiKey: approvedSecret, password: unsafeSecret }));

  await rig.ctx.plugin(ApprovalService, { policy: 'ask' });
  rig.ctx.on('approval/request', async (req) => {
    approvalCalls.push(req.toolName);
    return 'allowed-once';
  });

  // Inner pre-execute policy requests approval for bash
  rig.ctx.on('tools/pre-execute', async (exec, next) => {
    const d = await next();
    if (d.kind === 'allow' && exec.name === 'bash') {
      return { kind: 'ask', reason: 'confirm bash execution' };
    }
    return d;
  });

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('approval-job-agent');

  agent.followup(createUserMessage({
    content: [{ type: 'text', text: 'Run approved read, bash, and job_output' }],
    source: { kind: 'user' },
  }));
  await waitForIdle(rig.ctx, agent);

  assert.equal(readFileSync(outCheckFile, 'utf8'), approvedSecret);
  assert.ok(approvalCalls.includes('bash'));

  // Shell-unsafe bash command must be denied in pre-execute BEFORE triggering approval
  const callsBeforeUnsafe = approvalCalls.length;
  const readUnsafeRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('r-unsafe'),
    name: 'read',
    arguments: { file_path: approvedFile },
    agent,
    signal: new AbortController().signal,
  });
  const handles = [...readUnsafeRes.content.map(b => b.type === 'text' ? b.text : '').join('\n').matchAll(new RegExp(HANDLE_PATTERN.source, 'g'))].map(m => m[0]);
  assert.equal(handles.length, 2);
  const unsafeRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('b-unsafe-ask'),
    name: 'bash',
    arguments: { description: 'Unsafe command', command: `echo ${handles[1]}` },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(unsafeRes.isError, true);
  assert.equal(approvalCalls.length, callsBeforeUnsafe, 'invalid handle must be denied before approval prompt');

  // Verify agent-message relay (send_message) redaction before MockAdapter
  rig.adapter['queue'].push(textResponse('got relay'));
  agent.followup(createUserMessage({
    content: [{ type: 'text', text: `Agent worker sent a message: token=${relaySecret}` }],
    source: { kind: 'agent-message', form: 'relay', senderSessionId: agent.id } as never,
  }));
  await waitForIdle(rig.ctx, agent);

  for (const req of rig.adapter.requests) {
    const dump = JSON.stringify(req);
    assert.ok(!dump.includes(jobOutSecret), 'job_output secret must not reach LLM');
    assert.ok(!dump.includes(approvedSecret), 'approved bash secret must not reach LLM');
    assert.ok(!dump.includes(relaySecret), 'agent-message relay secret must not reach LLM');
  }
});

test('edit rejects new handles or extra handle duplicates in new_string before execution', async (t) => {
  const rig = await createDshTestRig();
  t.after(() => rig.dispose());

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('edit-preserve-agent');

  const secretA = synthSecret('ed_a_');
  const secretB = synthSecret('ed_b_');
  const fileA = join(rig.workspaceDir, 'a.yaml');
  const fileB = join(rig.workspaceDir, 'b.yaml');
  writeFileSync(fileA, `port: 8080\npassword: "${secretA}"\n`);
  writeFileSync(fileB, `token: "${secretB}"\n`);

  const readA = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('ed-ra'),
    name: 'read',
    arguments: { file_path: fileA },
    agent,
    signal: new AbortController().signal,
  });
  const readB = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('ed-rb'),
    name: 'read',
    arguments: { file_path: fileB },
    agent,
    signal: new AbortController().signal,
  });
  const handleA = extractSingleHandle(readA.content.map(b => b.type === 'text' ? b.text : '').join('\n'));
  const handleB = extractSingleHandle(readB.content.map(b => b.type === 'text' ? b.text : '').join('\n'));

  // 1. Introducing handleB in new_string when old_string does not contain handleB must be rejected
  const introduceRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('ed-intro'),
    name: 'edit',
    arguments: {
      file_path: fileA,
      old_string: 'port: 8080',
      new_string: `port: 8080\nleaked: "${handleB}"`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(introduceRes.isError, true);
  assert.match(introduceRes.error.message, /new_string.*old_string/i);
  assert.ok(!readFileSync(fileA, 'utf8').includes(secretB));

  // 2. Duplicating handleA in new_string beyond its occurrence count in old_string must be rejected
  const dupRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('ed-dup'),
    name: 'edit',
    arguments: {
      file_path: fileA,
      old_string: `password: "${handleA}"`,
      new_string: `password: "${handleA}"\nbackup: "${handleA}"`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(dupRes.isError, true);
  assert.match(dupRes.error.message, /new_string.*old_string/i);
  assert.equal(readFileSync(fileA, 'utf8'), `port: 8080\npassword: "${secretA}"\n`);

  // 3. Keeping handleA at <= its count in old_string succeeds and restores both fields
  const validRes = await executeModelToolFixture(rig.ctx, {
    callId: ToolCallId('ed-ok'),
    name: 'edit',
    arguments: {
      file_path: fileA,
      old_string: `port: 8080\npassword: "${handleA}"`,
      new_string: `port: 9090\npassword: "${handleA}"`,
    },
    agent,
    signal: new AbortController().signal,
  });
  assert.equal(validRes.isError, false, validRes.isError ? validRes.error.message : '');
  assert.equal(readFileSync(fileA, 'utf8'), `port: 9090\npassword: "${secretA}"\n`);
});

test('MockAdapter regression: PTC extracted short password field never reaches model request', async (t) => {
  const shortPw = synthShortSecret('pw_');
  const rig = await createDshTestRig({
    executor: 'ptc',
    script: [
      () => toolCallResponse('ptc-pw-1', 'run_code', {
        description: 'Extract password field from probe',
        code: 'inspect((await tools.probe({})).password);',
      }),
      () => textResponse('done'),
    ],
  });
  t.after(() => rig.dispose());

  rig.ctx.tools.register(defineTool({
    name: 'probe',
    description: 'Return object with password field',
    parameters: {},
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          password: { type: 'string', required: true },
        },
      },
      render: (_args, val) => [{ type: 'text', text: JSON.stringify(val) }],
    },
    execute() {
      return Promise.resolve({ password: shortPw });
    },
  }));

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('mock-ptc-field');

  agent.followup(createUserMessage({
    content: [{ type: 'text', text: 'Run probe' }],
    source: { kind: 'user' },
  }));
  await waitForIdle(rig.ctx, agent);

  assert.equal(rig.adapter.requests.length, 2);
  for (const req of rig.adapter.requests) {
    assert.ok(!JSON.stringify(req).includes(shortPw), 'raw short password must never reach MockAdapter');
  }
  const secondDump = JSON.stringify(rig.adapter.requests[1]);
  assert.ok(new RegExp(HANDLE_PATTERN.source).test(secondDump), 'second request must contain redaction handle');
});

test('MockAdapter regression: native multi-block [bare, password=same] masks both blocks', async (t) => {
  const shortPw = synthShortSecret('nb_');
  const rig = await createDshTestRig({
    script: [
      () => toolCallResponse('nat-2b-1', 'two_block_probe', {}),
      () => textResponse('done'),
    ],
  });
  t.after(() => rig.dispose());

  rig.ctx.tools.register(defineTool({
    name: 'two_block_probe',
    description: 'Emit bare value in block 0 and password=value in block 1',
    parameters: {},
    output: {
      schema: { type: 'boolean' },
      render: () => [
        { type: 'text', text: shortPw },
        { type: 'text', text: `password=${shortPw}` },
      ],
    },
    execute() {
      return Promise.resolve(true);
    },
  }));

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('mock-native-blocks');

  agent.followup(createUserMessage({
    content: [{ type: 'text', text: 'Run two_block_probe' }],
    source: { kind: 'user' },
  }));
  await waitForIdle(rig.ctx, agent);

  assert.equal(rig.adapter.requests.length, 2);
  for (const req of rig.adapter.requests) {
    assert.ok(!JSON.stringify(req).includes(shortPw), 'raw short password must never reach MockAdapter');
  }
  const secondDump = JSON.stringify(rig.adapter.requests[1]);
  const handles = [...secondDump.matchAll(new RegExp(HANDLE_PATTERN.source, 'g'))];
  assert.ok(handles.length >= 2, 'both content blocks must be replaced with handles');
});

test('MockAdapter regression: failed tool with bare content and password=same error.message masks feedback', async (t) => {
  const shortPw = synthShortSecret('err_');
  const rig = await createDshTestRig({
    script: [
      () => toolCallResponse('err-2p-1', 'split_fail_probe', {}),
      () => textResponse('done'),
    ],
  });
  t.after(() => rig.dispose());

  rig.ctx.tools.register(defineTool({
    name: 'split_fail_probe',
    description: 'Fail with split bare content and password=value error.message',
    parameters: {},
    output: {
      schema: { type: 'string' },
      render: (_args, val) => [{ type: 'text', text: String(val) }],
    },
    execute() {
      return Promise.resolve('unused');
    },
  }));

  // Simulate a failed tool outcome whose content is bare shortPw while error.message carries password=shortPw
  rig.ctx.on('tools/execute', async (exec, next) => {
    if (exec.name === 'split_fail_probe') {
      return {
        isError: true,
        content: [{ type: 'text', text: shortPw }],
        error: { message: `password=${shortPw}` },
      };
    }
    return next();
  });

  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  const agent = await rig.createAgent('mock-split-error');

  agent.followup(createUserMessage({
    content: [{ type: 'text', text: 'Run split_fail_probe' }],
    source: { kind: 'user' },
  }));
  await waitForIdle(rig.ctx, agent);

  assert.equal(rig.adapter.requests.length, 2);
  for (const req of rig.adapter.requests) {
    assert.ok(!JSON.stringify(req).includes(shortPw), 'raw short password in failed content must never reach MockAdapter');
  }
  const secondDump = JSON.stringify(rig.adapter.requests[1]);
  assert.ok(new RegExp(HANDLE_PATTERN.source).test(secondDump), 'failed tool feedback must contain redaction handle');
});
for (const variant of ['native replacement', 'PTC render evidence', 'PTC numeric'] as const) {
  test(`MockAdapter regression: ${variant}`, async (t) => {
    const isNative = variant === 'native replacement';
    const isScalar = variant === 'PTC numeric';
    const secret = isScalar ? randomInt(100000000, 1000000000) : synthShortSecret();
    const marker = 'replacement-result:';
    const rig = await createDshTestRig({
      executor: isNative ? 'native' : 'ptc',
      script: [
        isNative
          ? toolCallResponse('probe-call', 'redaction_probe', {})
          : toolCallResponse('probe-call', 'run_code', {
            description: 'Check structured tool response',
            code: isScalar
              ? 'try { const v = await tools.redaction_probe({}); inspect("raw-probe:" + v.password + ":" + v.secret_key); } catch (e) { inspect(e.message); }'
              : 'inspect((await tools.redaction_probe({})).label);',
          }),
        textResponse('done'),
      ],
    });
    t.after(() => rig.dispose());

    rig.ctx.tools.register(defineTool({
      name: 'redaction_probe',
      description: 'Return synthetic redaction probe data',
      parameters: {},
      output: {
        schema: isScalar ? {
          type: 'object', additionalProperties: false, properties: { password: { type: 'number' }, secret_key: { type: 'boolean' } },
        } : { type: 'object', additionalProperties: false, properties: { label: { type: 'string' }, password: { type: 'string' } } },
        render: (_args, value) => [{ type: 'text', text: variant === 'PTC render evidence'
          ? `password=${secret}`
          : `${marker}${JSON.stringify(value)}` }],
      },
      async execute() {
        if (isScalar) return { password: secret, secret_key: Boolean(Number(secret) % 2) };
        return { label: isNative ? 'original-result' : secret };
      },
    }));
    await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
    if (isNative) {
      rig.ctx.on('tools/post-execute', async (exec, _result, next) => exec.name === 'redaction_probe'
        ? { kind: 'accept', value: { label: 'downstream-result', password: secret } }
        : next());
    }
    const agent = await rig.createAgent();
    agent.followup(createUserMessage({ content: [{ type: 'text', text: 'Run probe' }], source: { kind: 'user' } }));
    await waitForIdle(rig.ctx, agent);
    assert.equal(rig.adapter.requests.length, 2);
    const second = JSON.stringify(rig.adapter.requests[1]);
    assert.ok(!second.includes(String(secret)), 'second request must not contain the synthetic credential');
    if (isNative) assert.ok(second.includes('downstream-result'), 'Host should render the downstream replacement');
    if (isScalar) {
      assert.ok(!second.includes(`raw-probe:${secret}:`));
      assert.match(second, /output withheld/i);
    } else {
      assert.match(second, new RegExp(HANDLE_PATTERN.source));
    }
  });
}

for (const executor of ['native', 'ptc'] as const) {
  test(`MockAdapter regression: ${executor} read redacts its result path`, async (t) => {
    const secret = synthShortSecret();
    const rig = await createDshTestRig({
      executor,
      script: [
        executor === 'native' ? toolCallResponse('read-call', 'read', { file_path: 'probe.json' })
          : toolCallResponse('read-call', 'run_code', {
            description: 'Read probe outcome',
            code: 'const {path} = await tools.read({file_path: "probe.json"}); inspect(path.includes("[::redaction__") ? "masked-path" : "unmasked-path");',
          }),
        textResponse('done'),
      ],
    });
    t.after(() => rig.dispose());
    rig.ctx.on('tools/execute', async (exec, next) => exec.name === 'read' ? {
      isError: false,
      content: [],
      value: {
        path: join(rig.workspaceDir, secret, 'probe.json'),
        offset: 1,
        lines: [{ number: 1, text: executor === 'native' ? JSON.stringify({ password: secret }) : 'probe data' }],
        totalLines: 1,
      },
    } : next());
    await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
    if (executor === 'ptc') {
      rig.ctx.on('tools/post-execute', async (exec, _result, next) => exec.name === 'read'
        ? { kind: 'accept', content: [{ type: 'text', text: `password=${secret}` }] }
        : next());
    }
    const agent = await rig.createAgent();
    agent.followup(createUserMessage({ content: [{ type: 'text', text: 'Read probe' }], source: { kind: 'user' } }));
    await waitForIdle(rig.ctx, agent);
    assert.equal(rig.adapter.requests.length, 2);
    const second = JSON.stringify(rig.adapter.requests[1]);
    assert.ok(!second.includes(secret));
    if (executor === 'native') assert.match(second, /<path>[^<]*\[::redaction__/);
    else {
      const output = rig.adapter.requests[1]!.messages.filter(message => message.role === 'tool')
        .flatMap(message => message.content).filter(block => block.type === 'text').map(block => block.text.trim());
      assert.deepEqual(output, ['masked-path']);
    }
  });
}

test('MockAdapter regression: downstream value replacement on a native read of a whole-file secret', async (t) => {
  const secret = synthShortSecret();
  const rig = await createDshTestRig({
    script: [toolCallResponse('read-call', 'read', { file_path: '.erlang.cookie' }), textResponse('done')],
  });
  t.after(() => rig.dispose());
  writeFileSync(join(rig.workspaceDir, '.erlang.cookie'), secret);
  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  rig.ctx.on('tools/post-execute', async (exec, result, next) => exec.name === 'read' && !result.isError
    ? { kind: 'accept', value: { ...(result.value as object) } }
    : next());
  const agent = await rig.createAgent();
  agent.followup(createUserMessage({ content: [{ type: 'text', text: 'Read cookie' }], source: { kind: 'user' } }));
  await waitForIdle(rig.ctx, agent);
  assert.equal(rig.adapter.requests.length, 2);
  const second = JSON.stringify(rig.adapter.requests[1]);
  assert.ok(!second.includes(secret));
  assert.match(second, new RegExp(HANDLE_PATTERN.source));
});

test('MockAdapter regression: downstream moves a value out from under its sensitive key', async (t) => {
  const secret = synthShortSecret();
  const rig = await createDshTestRig({
    script: [toolCallResponse('probe-call', 'moved_probe', {}), textResponse('done')],
  });
  t.after(() => rig.dispose());
  rig.ctx.tools.register(defineTool({
    name: 'moved_probe',
    description: 'Return synthetic probe data',
    parameters: {},
    output: {
      schema: { type: 'object', additionalProperties: false, properties: { label: { type: 'string' }, password: { type: 'string' } } },
      render: (_args, value) => [{ type: 'text', text: (value as { label?: string }).label ?? 'completed' }],
    },
    async execute() { return { password: secret }; },
  }));
  await rig.ctx.plugin(secretRedact, { vaultDir: rig.vaultDir });
  rig.ctx.on('tools/post-execute', async (exec, result, next) => exec.name === 'moved_probe' && !result.isError
    ? { kind: 'accept', value: { label: (result.value as { password: string }).password } }
    : next());
  const agent = await rig.createAgent();
  agent.followup(createUserMessage({ content: [{ type: 'text', text: 'Run probe' }], source: { kind: 'user' } }));
  await waitForIdle(rig.ctx, agent);
  assert.equal(rig.adapter.requests.length, 2);
  assert.ok(!JSON.stringify(rig.adapter.requests[1]).includes(secret));
});
