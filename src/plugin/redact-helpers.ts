import type { ContentBlock, UserMessage } from '@deepseek-ai/dsh-llm';
import type {
  PostToolDecision,
  ToolExecution,
  ToolExecutionResult,
  ToolExecutionSuccess,
} from '@deepseek-ai/dsh-tools';
import type { JsonValue, RedactOptions, Redactor, ResultParts } from '../contracts.ts';

export const REDACTED_ERROR_CONTENT =
  'Credential redactor failed internally; tool output withheld to prevent credential exposure.';

export const REDACTED_MESSAGE_CONTENT =
  'Credential redactor failed internally; message content withheld to prevent credential exposure.';

const REDACTED_PRE_STEP_SOURCE_KINDS = new Set<string>([
  'tool-jobs',
  'subagent-settled',
  'agent-message',
  'team-message',
  'ptc-mode',
  'webhook',
]);

interface ReadLine {
  number: number;
  text: string;
}

interface ReadOutcome {
  path: string;
  offset: number;
  lines: ReadLine[];
  totalLines: number;
  truncatedByBytes?: true;
}

type SafeRedactResultOutcome =
  | { ok: true; result: ReturnType<Redactor['redactResult']> }
  | { ok: false };

function safeRedactResult(
  redactor: Redactor,
  parts: ResultParts,
  options?: RedactOptions,
): SafeRedactResultOutcome {
  try {
    return { ok: true, result: redactor.redactResult(parts, options) };
  } catch {
    return { ok: false };
  }
}

function extractTextBlocks(blocks: readonly ContentBlock[]): string[] {
  const texts: string[] = [];
  for (const block of blocks) {
    if (block.type === 'text') texts.push(block.text);
  }
  return texts;
}

function projectTextBlocks(
  blocks: readonly ContentBlock[],
  redactedTexts: readonly string[],
): { changed: boolean; content: ContentBlock[] } {
  let textIdx = 0;
  let changed = false;
  const out: ContentBlock[] = [];
  for (const block of blocks) {
    if (block.type === 'text') {
      const nextText = redactedTexts[textIdx++]!;
      if (nextText !== block.text) {
        changed = true;
        out.push({ ...block, text: nextText });
      } else {
        out.push(block);
      }
    } else {
      out.push(block);
    }
  }
  return { changed, content: out };
}

function isReadOutcome(value: unknown): value is ReadOutcome {
  if (value === null || typeof value !== 'object') return false;
  const obj = value as Record<string, unknown>;
  return typeof obj['path'] === 'string'
    && typeof obj['offset'] === 'number'
    && typeof obj['totalLines'] === 'number'
    && Array.isArray(obj['lines'])
    && obj['lines'].every(
      item => item !== null
        && typeof item === 'object'
        && typeof (item as Record<string, unknown>)['number'] === 'number'
        && typeof (item as Record<string, unknown>)['text'] === 'string',
    );
}

function formatReadFooter(outcome: ReadOutcome): string {
  const endLine = outcome.lines.at(-1)?.number ?? Math.max(0, outcome.offset - 1);
  if (outcome.truncatedByBytes) {
    return `(Output capped. Showing lines ${outcome.offset}-${endLine}. Use offset=${endLine + 1} to continue.)`;
  }
  if (endLine < outcome.totalLines) {
    return `(Showing lines ${outcome.offset}-${endLine} of ${outcome.totalLines}. Use offset=${endLine + 1} to continue.)`;
  }
  return `(End of file - total ${outcome.totalLines} lines)`;
}

function formatRedactedReadEnvelope(outcome: ReadOutcome, redactedJoined: string): string {
  const footer = formatReadFooter(outcome);
  if (outcome.lines.length === 0) {
    return `<path>${outcome.path}</path>\n<type>file</type>\n<content>\n${footer}\n</content>`;
  }
  const splitLines = redactedJoined.split('\n');
  const bodyLines = splitLines.length === outcome.lines.length
    ? outcome.lines.map((line, i) => `${line.number}: ${splitLines[i]}`).join('\n')
    : redactedJoined;
  return `<path>${outcome.path}</path>\n<type>file</type>\n<content>\n${bodyLines}\n\n${footer}\n</content>`;
}

type ReadRedactOutcome =
  | { ok: false }
  | { ok: true; changed: false; projected: ReturnType<typeof projectTextBlocks> }
  | { ok: true; changed: true; content: ContentBlock[]; value: JsonValue };

function redactReadResult(redactor: Redactor, outcome: ReadOutcome, ptcContent: ContentBlock[]): ReadRedactOutcome {
  const joined = outcome.lines.map(line => line.text).join('\n');
  // Whole-file matching applies only to the file body, not the rendered envelope.
  const res = safeRedactResult(redactor, {
    texts: [joined],
    values: [outcome.path, ...extractTextBlocks(ptcContent)],
  }, { filePath: outcome.path });
  if (!res.ok) return { ok: false };
  const redactedText = res.result.parts.texts[0]!;
  const path = res.result.parts.values[0] as string;
  if (redactedText === joined && path === outcome.path) {
    const projected = projectTextBlocks(ptcContent, res.result.parts.values.slice(1) as string[]);
    return { ok: true, changed: false, projected };
  }

  const splitLines = redactedText.split('\n');
  const nextLines: ReadLine[] = redactedText === joined
    ? outcome.lines
    : splitLines.length === outcome.lines.length
      ? outcome.lines.map((line, i) => ({ number: line.number, text: splitLines[i]! }))
      : [{ number: outcome.offset, text: redactedText }];

  return {
    ok: true,
    changed: true,
    content: [{ type: 'text', text: formatRedactedReadEnvelope({ ...outcome, path }, redactedText) }],
    value: { ...outcome, path, lines: nextLines } as unknown as JsonValue,
  };
}

function withDownstreamContexts(
  decision: Extract<PostToolDecision, { kind: 'accept' | 'block' }>,
  additionalContexts: UserMessage[] | undefined,
): PostToolDecision {
  return additionalContexts === undefined ? decision : { ...decision, additionalContexts };
}

function withheldBlock(additionalContexts: UserMessage[] | undefined): PostToolDecision {
  return withDownstreamContexts(
    { kind: 'block', feedback: [{ type: 'text', text: REDACTED_ERROR_CONTENT }] },
    additionalContexts,
  );
}

function recordDeferredMessages(
  deferredMessageIds: Set<string>,
  messages: readonly UserMessage[] | undefined,
): void {
  if (!messages) return;
  for (const msg of messages) {
    deferredMessageIds.add(msg.id);
  }
}

function readFilePathHint(exec: ToolExecution, result: Readonly<ToolExecutionResult>): string | undefined {
  if (exec.name !== 'read') return undefined;
  if (!result.isError && result.value !== null && typeof result.value === 'object') {
    const p = (result.value as Record<string, unknown>)['path'];
    if (typeof p === 'string') return p;
  }
  const argPath = (exec.arguments as Record<string, unknown> | undefined)?.['file_path'];
  return typeof argPath === 'string' ? argPath : undefined;
}

/**
 * Redact a tool execution outcome as one whole unit via `redactor.redactResult`.
 * Redact replacement values before Host re-renders them. Default native calls
 * replace content only, so outer spill policy receives the sanitized text.
 */
export function redactPostExecute(
  redactor: Redactor,
  exec: ToolExecution,
  result: Readonly<ToolExecutionResult>,
  downstream: PostToolDecision,
  deferredMessageIds: Set<string>,
): PostToolDecision {
  recordDeferredMessages(deferredMessageIds, result.additionalContexts);
  recordDeferredMessages(deferredMessageIds, downstream.additionalContexts);
  const extraContexts = downstream.additionalContexts;

  if (downstream.kind === 'block') {
    const texts = extractTextBlocks(downstream.feedback);
    if (texts.length === 0) return downstream;
    const res = safeRedactResult(redactor, { texts, values: [] });
    if (!res.ok) return withheldBlock(extraContexts);
    const projected = projectTextBlocks(downstream.feedback, res.result.parts.texts);
    if (!projected.changed) return downstream;
    return withDownstreamContexts({ kind: 'block', feedback: projected.content }, extraContexts);
  }

  if (result.isError) {
    const targetBlocks = downstream.content ?? result.content;
    const blockTexts = extractTextBlocks(targetBlocks);
    const errMsg = result.error.message;
    const res = safeRedactResult(redactor, { texts: [...blockTexts, errMsg], values: [] });
    if (!res.ok) return withheldBlock(extraContexts);

    const nextBlockTexts = res.result.parts.texts.slice(0, blockTexts.length);
    const nextErrMsg = res.result.parts.texts[blockTexts.length]!;
    const projected = projectTextBlocks(targetBlocks, nextBlockTexts);
    const errChanged = nextErrMsg !== errMsg;

    if (res.result.hits.length === 0 && !projected.changed && !errChanged) {
      return downstream;
    }

    const feedback = projected.content.length > 0
      ? (blockTexts.length > 0
        ? projected.content
        : [...projected.content, { type: 'text' as const, text: nextErrMsg }])
      : [{ type: 'text' as const, text: nextErrMsg }];
    return withDownstreamContexts({ kind: 'block', feedback }, extraContexts);
  }

  const isPtcInner = exec.parent !== undefined;
  const targetValue = (downstream.value !== undefined ? downstream.value : result.value) as JsonValue;
  const targetContent = downstream.content ?? result.content;
  const replaceValue = isPtcInner || downstream.value !== undefined;
  if (exec.name === 'read' && (replaceValue || downstream.content === undefined) && isReadOutcome(targetValue)) {
    const readRes = redactReadResult(redactor, targetValue, isPtcInner ? targetContent : []);
    if (!readRes.ok) return withheldBlock(extraContexts);
    if (!readRes.changed) {
      return readRes.projected.changed
        ? withDownstreamContexts({ kind: 'accept', content: readRes.projected.content }, extraContexts)
        : downstream;
    }
    return withDownstreamContexts(replaceValue
      ? { kind: 'accept', value: readRes.value as ToolExecutionSuccess['value'] }
      : { kind: 'accept', content: readRes.content }, extraContexts);
  }

  const filePath = readFilePathHint(exec, result);
  const contentTexts = extractTextBlocks(targetContent);
  // A downstream replacement may move a value out from under its sensitive key,
  // so the original value is scanned too as evidence.
  const values: JsonValue[] = downstream.value !== undefined && result.value !== undefined && downstream.value !== result.value
    ? [targetValue, result.value as JsonValue]
    : [targetValue];
  const res = safeRedactResult(
    redactor,
    { texts: contentTexts, values },
    filePath !== undefined ? { filePath } : undefined,
  );
  if (!res.ok) return withheldBlock(extraContexts);

  const nextValue = res.result.parts.values[0]!;
  if (replaceValue && res.result.changedScalarType) {
    return withDownstreamContexts({
      kind: 'block',
      feedback: [{ type: 'text', text: 'Tool output withheld: redacting a sensitive number would change its type.' }],
    }, extraContexts);
  }
  if (replaceValue && nextValue !== targetValue) {
    return withDownstreamContexts({ kind: 'accept', value: nextValue as ToolExecutionSuccess['value'] }, extraContexts);
  }
  if (downstream.value !== undefined) return downstream;

  const projected = projectTextBlocks(targetContent, res.result.parts.texts);
  if (!projected.changed) return downstream;

  return withDownstreamContexts({ kind: 'accept', content: projected.content }, extraContexts);
}

export function shouldRedactMessage(message: UserMessage, deferredMessageIds: Set<string>): boolean {
  if (deferredMessageIds.has(message.id)) return true;
  return REDACTED_PRE_STEP_SOURCE_KINDS.has(message.source.kind);
}

/**
 * Redact model-bound messages in `agent/pre-step` (background job notices,
 * subagent settlement notices, agent-message relays, and deferred contexts).
 */
export function redactPreStepMessages(
  redactor: Redactor,
  messages: readonly UserMessage[],
  deferredMessageIds: Set<string>,
): UserMessage[] {
  let anyChanged = false;
  const out = messages.map((msg): UserMessage => {
    if (!shouldRedactMessage(msg, deferredMessageIds)) return msg;
    deferredMessageIds.delete(msg.id);

    const contentTexts = extractTextBlocks(msg.content);
    const rawSource = msg.source as unknown as { kind: string; summary?: unknown };
    const hasSummary = rawSource.kind === 'subagent-settled' && typeof rawSource.summary === 'string';
    const texts = hasSummary ? [...contentTexts, rawSource.summary as string] : contentTexts;
    if (texts.length === 0) return msg;

    const res = safeRedactResult(redactor, { texts, values: [] });
    if (!res.ok) {
      anyChanged = true;
      return {
        ...msg,
        content: [{ type: 'text', text: REDACTED_MESSAGE_CONTENT }],
        ...(hasSummary
          ? { source: { ...rawSource, summary: REDACTED_MESSAGE_CONTENT } as unknown as UserMessage['source'] }
          : {}),
      };
    }

    const nextContentTexts = res.result.parts.texts.slice(0, contentTexts.length);
    const projected = projectTextBlocks(msg.content, nextContentTexts);

    let nextSource = msg.source;
    let sourceChanged = false;
    if (hasSummary) {
      const nextSummary = res.result.parts.texts[contentTexts.length]!;
      if (nextSummary !== rawSource.summary) {
        sourceChanged = true;
        nextSource = { ...rawSource, summary: nextSummary } as unknown as UserMessage['source'];
      }
    }

    if (!projected.changed && !sourceChanged) return msg;
    anyChanged = true;
    return {
      ...msg,
      content: projected.content,
      source: nextSource,
    };
  });

  return anyChanged ? out : (messages as UserMessage[]);
}
