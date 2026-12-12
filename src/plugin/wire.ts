import type { Context } from '@deepseek-ai/cordis';
import type {} from '@deepseek-ai/dsh-agent';
import type {} from '@deepseek-ai/dsh-system-prompt';
import type {
  PostToolDecision,
  PreToolDecision,
  ToolExecution,
  ToolExecutionResult,
  ToolExecutionSuccess,
  ToolRunContext,
} from '@deepseek-ai/dsh-tools';
import { RUN_CODE_NAME } from '@deepseek-ai/dsh-tools';
import type { Redactor } from '../contracts.ts';
import { CREDENTIAL_REDACTION_PROMPT_SECTION, DEFAULT_PRESERVE_HANDLE_TOOLS } from './config.ts';
import { redactPostExecute, redactPreStepMessages } from './redact-helpers.ts';
import {
  abortedResult,
  normalizeToolError,
  prepareRestoredExecution,
} from './restore-helpers.ts';

/** A host may rename the program entry while retaining its original definition. */
function restorableDefinition(exec: ToolExecution) {
  for (let entry = exec.definition; entry; entry = entry.origin) {
    if (entry.name === RUN_CODE_NAME) return undefined;
  }
  return exec.definition;
}

export interface WireOptions {
  /** Register the credential redaction system prompt section when `systemPrompt` is available (default true). */
  registerPromptSection?: boolean;
  /** Replace the names of registered tools whose arguments retain handles. */
  preserveHandleTools?: readonly string[];
}

/**
 * Attach all DSH hooks for an already-constructed {@link Redactor}.
 * Separated from disk/rule loading so integration tests can wire a memory-backed redactor.
 */
export function wireSecretRedactor(ctx: Context, redactor: Redactor, options: WireOptions = {}): void {
  const deferredMessageIds = new Set<string>();
  const preserveHandleTools = new Set(options.preserveHandleTools ?? DEFAULT_PRESERVE_HANDLE_TOOLS);
  const restoredByExecution = new WeakMap<ToolExecution, string[]>();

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
    // Only the nested calls may restore handles, never the program source.
    if (!restorableDefinition(exec)) return decision;
    const prep = prepareRestoredExecution(redactor, exec, preserveHandleTools.has(exec.name));
    if (prep.kind === 'invalid') {
      return { kind: 'deny', reason: prep.reason };
    }
    return decision;
  });

  // Only the registered tool body sees restored values, not the frozen execution context.
  ctx.on('tools/execute', async (exec, next): Promise<ToolExecutionResult> => {
    const tool = restorableDefinition(exec);
    if (!tool) return next();
    const prep = prepareRestoredExecution(redactor, exec, preserveHandleTools.has(exec.name));
    if (prep.kind === 'passthrough') return next();
    if (prep.kind === 'invalid') {
      return {
        content: [{ type: 'text', text: `Error: ${prep.reason}` }],
        isError: true,
        error: { message: prep.reason },
      };
    }

    if (exec.signal.aborted) {
      return abortedResult(true);
    }

    // A root entry withdrawn during approval must fail through the normal dispatcher.
    // Program bindings are private to the parent registry, not root entries.
    if (!exec.parent && ctx.tools.get(exec.name, exec.agent) !== tool) return next();

    // exec arriving at tools/execute is the pipeline's ToolRunContext instance;
    // pass it directly so pipeline WeakMaps and outer wrappers stay intact.
    const runExec = exec as ToolRunContext;
    restoredByExecution.set(exec, prep.restoredValues);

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
    const restoredValues = restoredByExecution.get(exec);
    restoredByExecution.delete(exec);
    const downstream = await next();
    return redactPostExecute(redactor, exec, result, downstream, deferredMessageIds, restoredValues);
  });

  ctx.inject(['sessions'], (sessionCtx) => {
    sessionCtx.on('session/disposed', (session) => redactor.releaseSession(session.id));
  });

  // The entered messages are new inbox inputs, not the already-persisted history.
  ctx.inject(['agents'], (agentCtx) => {
    agentCtx.on('agent/pre-step', async ({ agent }, next) => {
      const decision = await next();
      if (decision.kind !== 'enter') return decision;
      const messages = redactPreStepMessages(
        redactor, decision.messages, deferredMessageIds, agent.session.header.parentSession !== undefined, agent.session.id,
      );
      if (messages === decision.messages) return decision;
      return { ...decision, messages };
    }, { prepend: true });
  });
}
