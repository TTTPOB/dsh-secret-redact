import { HarnessError } from '@deepseek-ai/dsh-llm';
import {
  TOOL_ABORTED,
  TOOL_ABORTED_BEFORE_DISPATCH,
  type ToolErrorInfo,
  type ToolExecution,
  type ToolExecutionResult,
} from '@deepseek-ai/dsh-tools';
import { HANDLE_PATTERN, type JsonValue, type Redactor } from '../contracts.ts';

const HANDLE_TEST = new RegExp(HANDLE_PATTERN.source);

function countHandles(text: string): Map<string, number> {
  const counts = new Map<string, number>();
  for (const match of text.matchAll(new RegExp(HANDLE_PATTERN.source, 'g'))) {
    const handle = match[0];
    counts.set(handle, (counts.get(handle) ?? 0) + 1);
  }
  return counts;
}

const SHELL_UNSAFE_REASON =
  'Cannot restore credential handle into bash command: the original value contains characters that bash '
  + 'would interpret (quoting, parameter expansion, globbing, or command separators). Pass it with an '
  + 'environment variable or ask the user instead.';

export type RestorePreparation =
  | { kind: 'passthrough' }
  | { kind: 'invalid'; reason: string }
  | { kind: 'restored'; args: JsonValue; restoredValues: string[] };

/** Validate and restore string leaves in a copy without changing the frozen pipeline arguments. */
export function prepareRestoredExecution(
  redactor: Redactor, exec: ToolExecution, preserveHandles: boolean,
): RestorePreparation {
  // The pipeline snapshots the arguments as lossless JSON before invoking either hook.
  const args = exec.arguments as JsonValue;
  let changed = false;
  const restoredValues = new Set<string>();
  let reason: string | undefined;

  function restore(value: JsonValue, topLevelField?: string): JsonValue {
    if (reason !== undefined) return value;
    if (typeof value === 'string') {
      if (!HANDLE_TEST.test(value)) return value;
      const result = redactor.restore(value);
      if (result.unresolved.length > 0) {
        reason = `Cannot execute ${exec.name}: unknown redaction handle(s) (${result.unresolved.join(', ')}). Copy the complete handle from tool output or ask the user.`;
        return value;
      }
      if (preserveHandles) return value;
      if (exec.name === 'bash' && topLevelField === 'command' && result.shellUnsafe.length > 0) {
        reason = SHELL_UNSAFE_REASON;
        return value;
      }
      if (exec.name === 'edit' && topLevelField === 'new_string') {
        const { old_string: oldString } = args as Record<string, JsonValue>;
        const oldCounts = countHandles(typeof oldString === 'string' ? oldString : '');
        const disallowed = [...countHandles(value)].filter(([handle, count]) => count > (oldCounts.get(handle) ?? 0));
        if (disallowed.length > 0) {
          reason = `Cannot execute edit: new_string introduces or duplicates redaction handle(s) not preserved from old_string (${disallowed.map(([handle]) => handle).join(', ')}). Only handles present in old_string may be kept in new_string.`;
          return value;
        }
      }
      for (const restoredValue of result.restoredValues ?? []) restoredValues.add(restoredValue);
      changed = true;
      return result.value;
    }
    if (Array.isArray(value)) return value.map(item => restore(item));
    if (value !== null && typeof value === 'object') {
      return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, restore(child, value === args ? key : undefined)]));
    }
    return value;
  }

  const restored = restore(args);
  if (reason !== undefined) return { kind: 'invalid', reason };
  if (!changed) return { kind: 'passthrough' };
  return { kind: 'restored', args: restored, restoredValues: [...restoredValues] };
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
