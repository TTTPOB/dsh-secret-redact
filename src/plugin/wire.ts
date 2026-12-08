import type { Context } from '@deepseek-ai/cordis';
import type {} from '@deepseek-ai/dsh-agent';
import type {} from '@deepseek-ai/dsh-system-prompt';
import type {
  PostToolDecision,
  PreToolDecision,
  ToolExecutionResult,
  ToolExecutionSuccess,
  ToolRunContext,
} from '@deepseek-ai/dsh-tools';
import type { Redactor } from '../contracts.ts';
import { CREDENTIAL_REDACTION_PROMPT_SECTION } from './config.ts';
import { redactPostExecute, redactPreStepMessages } from './redact-helpers.ts';
import {
  abortedResult,
  normalizeToolError,
  prepareRestoredExecution,
} from './restore-helpers.ts';

export interface WireOptions {
  /** Register the credential redaction system prompt section when `systemPrompt` is available (default true). */
  registerPromptSection?: boolean;
}

/**
 * Attach all DSH hooks for an already-constructed {@link Redactor}.
 * Separated from disk/rule loading so integration tests can wire a memory-backed redactor.
 */
export function wireSecretRedactor(ctx: Context, redactor: Redactor, options: WireOptions = {}): void {
  const deferredMessageIds = new Set<string>();

  if (options.registerPromptSection !== false) {
    ctx.inject(['systemPrompt'], (promptCtx) => {
      promptCtx.systemPrompt.section({
        name: 'secret-redact',
        order: 950,
        text: CREDENTIAL_REDACTION_PROMPT_SECTION,
        interpolate: false,
      });
    });
  }

  // Reject unresolved handles, shell-unsafe bash values, or new handles in edit.new_string
  // before approval prompts and dispatch.
  ctx.on('tools/pre-execute', async (exec, next): Promise<PreToolDecision> => {
    const decision = await next();
    if (decision.kind === 'deny' || decision.kind === 'cancel') {
      return decision;
    }
    const prep = prepareRestoredExecution(redactor, exec);
    if (prep.kind === 'invalid') {
      return { kind: 'deny', reason: prep.reason };
    }
    return decision;
  });

  // Restore complete handles into a detached copy of bash/edit arguments at execution time,
  // keeping frozen exec.arguments, session logs, and approval payloads in handle form.
  ctx.on('tools/execute', async (exec, next): Promise<ToolExecutionResult> => {
    const prep = prepareRestoredExecution(redactor, exec);
    if (prep.kind === 'passthrough') return next();
    if (prep.kind === 'invalid') {
      return {
        content: [{ type: 'text', text: `Error: ${prep.reason}` }],
        isError: true,
        error: { message: prep.reason },
      };
    }

    const tool = ctx.tools.executable(exec.name, exec.agent, exec.toolSet);
    if (tool === undefined) return next();

    if (exec.signal.aborted) {
      return abortedResult(true);
    }

    // exec arriving at tools/execute is the pipeline's ToolRunContext instance;
    // pass it directly so pipeline WeakMaps and outer wrappers stay intact.
    const runExec = exec as unknown as ToolRunContext;

    try {
      const value = await tool.execute(prep.args, runExec);
      if (exec.signal.aborted) {
        return abortedResult(false);
      }
      return {
        isError: false,
        value: value as ToolExecutionSuccess['value'],
        content: [],
      };
    } catch (error: unknown) {
      return normalizeToolError(error, exec.signal);
    }
  });

  // Normal registration (no prepend) so spill-policy (earlier registration)
  // remains outer and stores the redacted output.
  ctx.on('tools/post-execute', async (exec, result, next): Promise<PostToolDecision> => {
    const downstream = await next();
    return redactPostExecute(redactor, exec, result, downstream, deferredMessageIds);
  });

  // Redact background job notices, subagent settlements, agent relays, and deferred contexts
  // right before they are committed to the session log and next model request.
  ctx.inject(['agents'], (agentCtx) => {
    agentCtx.on('agent/pre-step', async (_payload, next) => {
      const decision = await next();
      if (decision.kind !== 'enter') return decision;
      const messages = redactPreStepMessages(redactor, decision.messages, deferredMessageIds);
      if (messages === decision.messages) return decision;
      return { ...decision, messages };
    }, { prepend: true });
  });
}
