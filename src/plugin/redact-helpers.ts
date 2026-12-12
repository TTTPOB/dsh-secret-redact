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

// These Harness-authored messages are configuration, not tool or agent output.
const HARNESS_CONTEXT_SOURCE_KINDS = new Set<string>([
  'agent-instructions',
  'skill-catalog',
  'runtime-context',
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

function redactReadResult(
  redactor: Redactor,
  outcome: ReadOutcome,
  ptcContent: ContentBlock[],
  options: RedactOptions,
): ReadRedactOutcome {
  const joined = outcome.lines.map(line => line.text).join('\n');
  // Whole-file matching applies only to the file body, not the rendered envelope.
  const res = safeRedactResult(redactor, {
    texts: [joined],
    values: [outcome.path, ...extractTextBlocks(ptcContent)],
  }, { ...options, filePath: outcome.path });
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
  restoredValues: string[] | undefined,
): PostToolDecision {
  recordDeferredMessages(deferredMessageIds, result.additionalContexts);
  recordDeferredMessages(deferredMessageIds, downstream.additionalContexts);
  const extraContexts = downstream.additionalContexts;
  const options: RedactOptions = { sessionId: exec.agent?.session.id, restoredValues };

  if (downstream.kind === 'block') {
    const texts = extractTextBlocks(downstream.feedback);
    const res = safeRedactResult(redactor, { texts, values: [] }, options);
    if (!res.ok) return withheldBlock(extraContexts);
    const projected = projectTextBlocks(downstream.feedback, res.result.parts.texts);
    if (!projected.changed) return downstream;
    return withDownstreamContexts({ kind: 'block', feedback: projected.content }, extraContexts);
  }

  if (result.isError) {
    const targetBlocks = downstream.content ?? result.content;
    const blockTexts = extractTextBlocks(targetBlocks);
    const errMsg = result.error.message;
    const res = safeRedactResult(redactor, { texts: [...blockTexts, errMsg], values: [] }, options);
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
    const readRes = redactReadResult(redactor, targetValue, isPtcInner ? targetContent : [], options);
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
    { ...options, filePath },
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

/** Redact new input before AgentLoop appends it to the model-visible history. */
export function redactPreStepMessages(
  redactor: Redactor,
  messages: UserMessage[],
  deferredMessageIds: Set<string>,
  isChildSession: boolean,
  sessionId: string,
): UserMessage[] {
  let anyChanged = false;
  const out = messages.map((msg): UserMessage => {
    const { source } = msg;
    const deferred = deferredMessageIds.delete(msg.id);
    if (HARNESS_CONTEXT_SOURCE_KINDS.has(source.kind)) return msg;
    // Root user input remains verbatim; delegated and deferred messages are scanned.
    if (source.kind === 'user' && !isChildSession && !deferred) return msg;

    const contentTexts = extractTextBlocks(msg.content);
    const summary = 'summary' in source && typeof source.summary === 'string' ? source.summary : undefined;
    const texts = summary === undefined ? contentTexts : [...contentTexts, summary];
    if (texts.length === 0) return msg;

    const res = safeRedactResult(redactor, { texts, values: [] }, { sessionId });
    if (!res.ok) {
      anyChanged = true;
      const nextSource = summary === undefined ? source : { ...source, summary: REDACTED_MESSAGE_CONTENT };
      return {
        ...msg,
        content: [{ type: 'text', text: REDACTED_MESSAGE_CONTENT }],
        source: nextSource,
      };
    }

    const projected = projectTextBlocks(msg.content, res.result.parts.texts);
    const nextSummary = summary === undefined ? undefined : res.result.parts.texts[contentTexts.length];
    if (!projected.changed && nextSummary === summary) return msg;

    anyChanged = true;
    const nextSource = nextSummary === undefined || nextSummary === summary ? source : { ...source, summary: nextSummary };
    return { ...msg, content: projected.content, source: nextSource };
  });

  return anyChanged ? out : messages;
}
