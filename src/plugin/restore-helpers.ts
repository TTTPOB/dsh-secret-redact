import { HarnessError } from '@deepseek-ai/dsh-llm';
import {
  TOOL_ABORTED,
  TOOL_ABORTED_BEFORE_DISPATCH,
  type ToolErrorInfo,
  type ToolExecution,
  type ToolExecutionResult,
} from '@deepseek-ai/dsh-tools';
import { HANDLE_PATTERN, type Redactor } from '../contracts.ts';

const HANDLE_TEST = new RegExp(HANDLE_PATTERN.source);

export function containsHandle(text: string): boolean {
  return HANDLE_TEST.test(text);
}

function countHandles(text: string): Map<string, number> {
  const counts = new Map<string, number>();
  for (const match of text.matchAll(new RegExp(HANDLE_PATTERN.source, 'g'))) {
    const handle = match[0];
    counts.set(handle, (counts.get(handle) ?? 0) + 1);
  }
  return counts;
}

function unknownHandleReason(toolName: string, field: string, unresolved: readonly string[]): string {
  return `Cannot execute ${toolName}: unknown redaction handle(s) in ${field} (${unresolved.join(', ')}). Copy the complete handle from tool output or ask the user.`;
}

function editNewHandleReason(disallowed: readonly string[]): string {
  return `Cannot execute edit: new_string introduces or duplicates redaction handle(s) not preserved from old_string (${disallowed.join(', ')}). Only handles present in old_string may be kept in new_string.`;
}

const SHELL_UNSAFE_REASON =
  'Cannot restore credential handle into bash command: the original value contains shell-special characters. Pass it via an environment variable or ask the user instead.';

export type RestorePreparation =
  | { kind: 'passthrough' }
  | { kind: 'invalid'; reason: string }
  | { kind: 'restored'; args: Record<string, unknown> };

/**
 * Validate and prepare a detached copy of `exec.arguments` with complete handles
 * restored for `bash` (`command`) and `edit` (`old_string`, `new_string`), leaving
 * `exec.arguments` itself untouched in handle form.
 * Used by both `tools/pre-execute` (denial check) and `tools/execute` (restoration).
 */
export function prepareRestoredExecution(redactor: Redactor, exec: ToolExecution): RestorePreparation {
  const args = exec.arguments as Record<string, unknown> | undefined;
  if (!args || typeof args !== 'object') return { kind: 'passthrough' };

  if (exec.name === 'bash') {
    const command = args['command'];
    if (typeof command !== 'string' || !containsHandle(command)) {
      return { kind: 'passthrough' };
    }
    const res = redactor.restore(command);
    if (res.unresolved.length > 0) {
      return { kind: 'invalid', reason: unknownHandleReason('bash', 'command', res.unresolved) };
    }
    if (res.shellUnsafe.length > 0) {
      return { kind: 'invalid', reason: SHELL_UNSAFE_REASON };
    }
    return { kind: 'restored', args: { ...args, command: res.value } };
  }

  if (exec.name === 'edit') {
    const oldString = args['old_string'];
    const newString = args['new_string'];
    const hasOld = typeof oldString === 'string' && containsHandle(oldString);
    const hasNew = typeof newString === 'string' && containsHandle(newString);
    if (!hasOld && !hasNew) return { kind: 'passthrough' };

    let nextOld = oldString;
    let nextNew = newString;
    if (hasOld) {
      const res = redactor.restore(oldString);
      if (res.unresolved.length > 0) {
        return { kind: 'invalid', reason: unknownHandleReason('edit', 'old_string', res.unresolved) };
      }
      nextOld = res.value;
    }

    if (hasNew) {
      const oldCounts = typeof oldString === 'string' ? countHandles(oldString) : new Map<string, number>();
      const newCounts = countHandles(newString);
      const disallowed: string[] = [];
      for (const [handle, count] of newCounts) {
        if (count > (oldCounts.get(handle) ?? 0)) {
          disallowed.push(handle);
        }
      }
      if (disallowed.length > 0) {
        return { kind: 'invalid', reason: editNewHandleReason(disallowed) };
      }
      const res = redactor.restore(newString);
      if (res.unresolved.length > 0) {
        return { kind: 'invalid', reason: unknownHandleReason('edit', 'new_string', res.unresolved) };
      }
      nextNew = res.value;
    }

    return {
      kind: 'restored',
      args: {
        ...args,
        ...(hasOld ? { old_string: nextOld } : {}),
        ...(hasNew ? { new_string: nextNew } : {}),
      },
    };
  }

  return { kind: 'passthrough' };
}

export function abortedResult(beforeDispatch: boolean): ToolExecutionResult {
  const message = beforeDispatch ? 'tool call aborted before dispatch' : 'tool call aborted';
  const code = beforeDispatch ? TOOL_ABORTED_BEFORE_DISPATCH : TOOL_ABORTED;
  return {
    content: [{ type: 'text', text: `Error: ${message}` }],
    isError: true,
    error: {
      message,
      info: { name: 'AbortError', code },
    },
  };
}

export function normalizeToolError(error: unknown, signal: AbortSignal): ToolExecutionResult {
  const harness = error instanceof HarnessError ? { name: error.name, code: error.code } : undefined;
  const info: ToolErrorInfo | undefined = harness ?? (
    signal.aborted && (error === signal.reason || (error instanceof Error && error.name === 'AbortError'))
      ? { name: 'AbortError', code: TOOL_ABORTED }
      : undefined
  );
  const message = error instanceof Error
    ? (error.message.length > 0 ? error.message : error.name)
    : String(error);
  return {
    content: [{ type: 'text', text: `Error: ${message}` }],
    isError: true,
    error: {
      message,
      ...(info !== undefined ? { info } : {}),
    },
  };
}
