import { randomBytes, randomInt } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Context } from '@deepseek-ai/cordis';
import AgentRegistry, { type Agent } from '@deepseek-ai/dsh-agent';
import AgentLoop from '@deepseek-ai/dsh-agent-loop';
import BashLocal from '@deepseek-ai/dsh-bash-local';
import FileSystem from '@deepseek-ai/dsh-fs-local';
import * as FsObservationPolicy from '@deepseek-ai/dsh-fs-observation-policy';
import JobsLocal from '@deepseek-ai/dsh-jobs-local';
import LlmRuntime, {
  LlmAdapter,
  ToolCallId,
  type GenerateOptions,
  type LlmResolvedModelInfo,
  type StreamChunk,
} from '@deepseek-ai/dsh-llm';
import NodePtcRuntime from '@deepseek-ai/dsh-ptc-runtime-node';
import SandboxLocal from '@deepseek-ai/dsh-sandbox-local';
import SandboxPolicy from '@deepseek-ai/dsh-sandbox-policy';
import SessionStore from '@deepseek-ai/dsh-session-store';
import { MemorySessionDataService as SessionData } from '@deepseek-ai/dsh-agent-loop-testkit';
import { type SessionEvent, SessionId } from '@deepseek-ai/dsh-session';
import SessionProjectionRegistry from '@deepseek-ai/dsh-session-projection';
import * as ShellEnv from '@deepseek-ai/dsh-shell-env';
import SpillLocal from '@deepseek-ai/dsh-spill-local';
import * as SpillPolicy from '@deepseek-ai/dsh-spill-policy';
import SubprocessLocal from '@deepseek-ai/dsh-subprocess-local';
import SystemPrompt from '@deepseek-ai/dsh-system-prompt';
import * as ToolBash from '@deepseek-ai/dsh-tool-bash';
import * as NativeToolRegistry from '@deepseek-ai/dsh-tool-registry-native';
import * as PtcToolRegistry from '@deepseek-ai/dsh-tool-registry-ptc';
import * as ToolFs from '@deepseek-ai/dsh-tool-fs';
import * as ToolJobs from '@deepseek-ai/dsh-tool-jobs';
import ToolRuntime from '@deepseek-ai/dsh-tools';
import WorkingDirectory from '@deepseek-ai/dsh-working-directory';

const SYNTH_ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/** Generate a fresh random synthetic credential string at runtime (never a real secret). */
export function synthSecret(prefix = 'syn_', bytes = 18): string {
  const len = Math.ceil((bytes * 4) / 3);
  let out = prefix;
  for (let i = 0; i < len; i++) {
    out += SYNTH_ALNUM[randomInt(SYNTH_ALNUM.length)];
  }
  return out;
}

/** Generate a short synthetic credential below statistical minLength, detected only via field/context rules. */
export function synthShortSecret(prefix = 'p_'): string {
  return prefix + randomBytes(2).toString('hex');
}

export function synthUnsafeSecret(): string {
  return `p@ss word$${randomBytes(6).toString('hex')};echo`;
}

export function textResponse(text: string): StreamChunk[] {
  return [
    { type: 'block-start', index: 0, blockType: 'text' },
    { type: 'text-delta', index: 0, text },
    { type: 'block-end', index: 0, block: { type: 'text', text } },
    { type: 'usage', usage: { inputTokens: 10, outputTokens: text.length } },
    { type: 'finish', reason: { kind: 'stop' } },
  ];
}

export function toolCallResponse(rawCallId: string, name: string, args: object): StreamChunk[] {
  const callId = ToolCallId(rawCallId);
  const argumentsJson = JSON.stringify(args);
  return [
    { type: 'block-start', index: 0, blockType: 'tool-call' },
    { type: 'tool-call-delta', index: 0, id: callId, name, argumentsDelta: argumentsJson },
    {
      type: 'block-end',
      index: 0,
      block: { type: 'tool-call', id: callId, name, arguments: argumentsJson },
    },
    { type: 'usage', usage: { inputTokens: 10, outputTokens: 5 } },
    { type: 'finish', reason: { kind: 'tool-calls' } },
  ];
}

export type ScriptEntry = StreamChunk[] | ((options: GenerateOptions) => StreamChunk[]);

export class ScriptedMockAdapter extends LlmAdapter {
  readonly requests: GenerateOptions[] = [];
  private readonly queue: ScriptEntry[];

  constructor(script: ScriptEntry[]) {
    super();
    this.queue = [...script];
  }

  override resolveModel(provider: string, model: string): Promise<LlmResolvedModelInfo> {
    return Promise.resolve({ provider, id: model, name: model });
  }

  override async *stream(options: GenerateOptions): AsyncIterable<StreamChunk> {
    this.requests.push(options);
    const next = this.queue.shift();
    if (!next) throw new Error('ScriptedMockAdapter: script exhausted');
    const chunks = typeof next === 'function' ? next(options) : next;
    for (const chunk of chunks) {
      if (options.signal?.aborted) throw new Error('aborted');
      yield chunk;
    }
  }
}

export function waitForIdle(ctx: Context, agent: Agent): Promise<void> {
  if (agent.status === 'idle') return Promise.resolve();
  return new Promise((resolve) => {
    const dispose = ctx.on('agent/status', ({ agent: subject, status }) => {
      if (subject === agent && status === 'idle') {
        dispose();
        resolve();
      }
    });
  });
}

export interface DshTestRig {
  ctx: Context;
  rootDir: string;
  workspaceDir: string;
  spillDir: string;
  vaultDir: string;
  adapter: ScriptedMockAdapter;
  readonly hasBodyArguments: boolean;
  createAgent(id?: string): Promise<Agent>;
  events(agent: Agent): readonly SessionEvent[];
  dispose(): Promise<void>;
}

export interface DshTestRigOptions {
  executor?: 'native' | 'ptc';
  spillThresholdTokens?: number;
  withJobs?: boolean;
  withFsObservation?: boolean;
  script?: ScriptEntry[];
}

export async function createDshTestRig(options: DshTestRigOptions = {}): Promise<DshTestRig> {
  const rootDir = mkdtempSync(join(tmpdir(), 'dsh-secret-redact-test-'));
  const workspaceDir = join(rootDir, 'workspace');
  const spillDir = join(rootDir, 'spill');
  const vaultDir = join(rootDir, 'vault');
  const { mkdirSync } = await import('node:fs');
  mkdirSync(workspaceDir, { recursive: true });
  mkdirSync(spillDir, { recursive: true });

  const ctx = new Context();
  const adapter = new ScriptedMockAdapter(options.script ?? []);

  await ctx.plugin(LlmRuntime);
  await ctx.plugin(SessionStore);
  await ctx.plugin(SessionData);
  await ctx.plugin(SessionProjectionRegistry);
  await ctx.plugin(SystemPrompt, { personaPrefix: '', includeHarnessIdentity: false });
  await ctx.plugin(ToolRuntime);
  let hasBodyArguments = false;
  ctx.on('tools/execute', (exec, next) => {
    hasBodyArguments = 'withBodyArguments' in exec;
    return next();
  });
  await ctx.plugin(FileSystem, { cwd: workspaceDir });
  if (options.withFsObservation !== false) {
    await ctx.plugin(FsObservationPolicy);
  }
  await ctx.plugin(SubprocessLocal);
  await ctx.plugin(SandboxLocal, {});
  await ctx.plugin(SandboxPolicy, { mode: 'danger-full-access' });
  await ctx.plugin(WorkingDirectory, { cwd: workspaceDir });
  await ctx.plugin(ShellEnv);
  await ctx.plugin(BashLocal, { cwd: workspaceDir });

  if (options.withJobs !== false) {
    await ctx.plugin(JobsLocal);
  }

  await ctx.plugin(SpillLocal, { root: spillDir });
  await ctx.plugin(SpillPolicy, {
    ...(options.spillThresholdTokens !== undefined ? { maxInlineTokens: options.spillThresholdTokens } : {}),
  });

  if (options.executor === 'ptc') {
    await ctx.plugin(NodePtcRuntime, { executionMode: 'per-call' });
    await ctx.plugin(PtcToolRegistry, {});
  } else {
    await ctx.plugin(NativeToolRegistry);
  }

  await ctx.plugin(ToolBash, {
    enableRunInBackground: options.withJobs !== false,
    promoteOnTimeout: false,
  });
  await ctx.plugin(ToolFs, { applyPatch: false });
  if (options.withJobs !== false) {
    await ctx.plugin(ToolJobs, { inlineOutputBytes: 2048, completionDelivery: 'wakeup' });
  }

  await ctx.plugin(AgentRegistry);
  await ctx.plugin(AgentLoop, {});
  ctx.llm.registerAdapter(['mock'], adapter);

  return {
    ctx,
    rootDir,
    workspaceDir,
    spillDir,
    vaultDir,
    adapter,
    get hasBodyArguments() { return hasBodyArguments; },
    createAgent(id = 'test-agent') {
      return ctx.agentLoop.create(SessionId(id), { provider: 'mock', model: 'mock' }, { cwd: workspaceDir });
    },
    events(agent: Agent) {
      return agent.session.snapshotEvents();
    },
    async dispose() {
      await ctx.fiber.dispose();
      rmSync(rootDir, { recursive: true, force: true });
    },
  };
}
