import { HANDLE_PATTERN } from '../contracts.ts';
import type {
  CreateRedactorOptions,
  DetectionLayer,
  Hit,
  JsonValue,
  RedactOptions,
  RedactResult,
  Redactor,
  ResultParts,
  StatisticalOptions,
} from '../contracts.ts';
import { scanCliFlags } from './cli.ts';
import { compileFormatRules, scanFormatRules } from './format.ts';
import type { CompiledFormatRule, ObjectScope } from './format.ts';
import { compileRules, matchPathSegments, normalizeKey } from './rules.ts';
import type { CompiledRules, DocumentPathStep } from './rules.ts';
import {
  PLACEHOLDER_RE,
  collectDigestContextSpans,
  collectPlaceholderSpans,
  collectSkipSpans,
  collectStatisticalRunHits,
  evaluateStatisticalCandidate,
  getCl100kTokenCount,
  isCoveredByAnySpan,
  isStructuralFragment,
  matchesNotSecretShape,
  overlapsAnySpan,
  splitStructuralRuns,
  scanParameterExpansions,
  scanUnstructuredCandidates,
  scanUrls,
} from './statistical.ts';
import type { Span } from './statistical.ts';
import { parseStructuredDocuments } from './structured.ts';
import type { ParsedLeaf } from './structured.ts';
import { restoreText } from './restore.ts';

const DEFAULT_STATISTICAL: StatisticalOptions = {
  minLength: 12,
  maxCharsPerToken: 2.5,
};

const HANDLE_EXACT_RE = new RegExp(`^${HANDLE_PATTERN.source}$`);
const UPPER_ENV_RE = /^[A-Z][A-Z0-9_]*$/;
const MIN_SESSION_PROPAGATE_LEN = 4;
const MIN_GLOBAL_PROPAGATE_LEN = 8;
const HANDLE_PREFIX = '[::redaction__';

/** Keys and value shape of a Host attachment reference verified against stored objects. */
const ATTACHMENT_ID_KEY = 'attachment_id';
const ATTACHMENT_ID_VALUE_RE = /^sha256:[0-9a-f]{64}$/;
const IMAGE_REF_MEDIA_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);

const LAYER_PRIORITY: Record<DetectionLayer, number> = {
  field: 4,
  format: 3,
  statistical: 2,
  known: 1,
};

interface InternalHit {
  start: number;
  end: number;
  value: string;
  layer: DetectionLayer;
  ruleId: string;
  propagateValues?: string[];
}

interface ContextFormatEntry {
  requireContext: string[];
  compiled: CompiledFormatRule;
}

interface JsonLeafTarget {
  nonString?: true;
  text: string;
  handleSpans: Span[];
  placeholderSpans: Span[];
  digestSpans: Span[];
  /** Attachment reference: no detection layer or known-value propagation may rewrite it. */
  protectedRef?: true;
  hits: InternalHit[];
}

const SET_COOKIE_ATTRS = new Set([
  'path',
  'domain',
  'expires',
  'max-age',
  'samesite',
  'httponly',
  'secure',
  'partitioned',
  'priority',
]);

function collectExistingHandleSpans(text: string): Span[] {
  const spans: Span[] = [];
  const re = new RegExp(HANDLE_PATTERN.source, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    spans.push({ start: m.index, end: m.index + m[0].length });
  }
  return spans;
}

function findTrimmedBounds(text: string): [number, number] {
  let s = 0;
  let e = text.length;
  while (s < e && /\s/.test(text[s])) s++;
  while (e > s && /\s/.test(text[e - 1])) e--;
  return [s, e];
}

function matchEnvSuffix(rawKey: string, compiled: CompiledRules): string | undefined {
  if (!UPPER_ENV_RE.test(rawKey)) return undefined;
  for (const suffix of compiled.envSuffixes) {
    if (rawKey.endsWith(suffix)) {
      return suffix;
    }
  }
  return undefined;
}

function emitHeaderValueHits(
  headerNameLower: string,
  valText: string,
  valOffset: number,
  ruleId: string,
  addHit: (h: InternalHit) => void,
): void {
  const trimmed = valText.trim();
  if (trimmed.length === 0) return;

  const leadingWs = valText.length - valText.trimStart().length;
  const baseStart = valOffset + leadingWs;

  if (headerNameLower === 'authorization' || headerNameLower === 'proxy-authorization') {
    const schemeMatch = /^(?:Bearer|Basic|Token|Digest|ApiKey)\s+(.+)$/i.exec(trimmed);
    if (schemeMatch && schemeMatch[1].trim().length > 0) {
      const token = schemeMatch[1].trim();
      const idx = trimmed.indexOf(token);
      addHit({
        start: baseStart + idx,
        end: baseStart + idx + token.length,
        value: token,
        layer: 'field',
        ruleId,
      });
      return;
    }
  }

  if (headerNameLower === 'cookie' || headerNameLower === 'set-cookie') {
    if (trimmed.includes('=')) {
      const partRe = /([^;=,\s][^;=]*?)=([^;\r\n]*)/g;
      let m: RegExpExecArray | null;
      let matchedAny = false;
      while ((m = partRe.exec(trimmed)) !== null) {
        const kLower = m[1].trim().toLowerCase();
        if (headerNameLower === 'set-cookie' && SET_COOKIE_ATTRS.has(kLower)) {
          continue;
        }
        const vRaw = m[2];
        const vTrim = vRaw.trim();
        if (vTrim.length === 0) continue;
        const eqPos = m.index + m[1].length + 1;
        const vLead = vRaw.length - vRaw.trimStart().length;
        const vStart = baseStart + eqPos + vLead;
        addHit({
          start: vStart,
          end: vStart + vTrim.length,
          value: vTrim,
          layer: 'field',
          ruleId,
        });
        matchedAny = true;
      }
      if (matchedAny) return;
    }
  }

  addHit({
    start: baseStart,
    end: baseStart + trimmed.length,
    value: trimmed,
    layer: 'field',
    ruleId,
  });
}

function scanHttpHeadersInText(
  text: string,
  compiled: CompiledRules,
  addHit: (h: InternalHit) => void,
): void {
  if (compiled.headers.size === 0) return;

  const lineHeaderRe = /(?:^|[\r\n])([A-Za-z][A-Za-z0-9-]*)[ \t]*:[ \t]*([^\r\n]+)/g;
  let m: RegExpExecArray | null;
  while ((m = lineHeaderRe.exec(text)) !== null) {
    const hName = m[1];
    const hLower = hName.toLowerCase();
    if (!compiled.headers.has(hLower)) continue;
    const valRaw = m[2];
    const valOffset = m.index + m[0].length - valRaw.length;
    emitHeaderValueHits(hLower, valRaw, valOffset, `generic:header:${hLower}`, addHit);
  }
}

function scanTextAssignments(
  text: string,
  compiled: CompiledRules,
  coveredRanges: Span[],
  addHit: (h: InternalHit) => void,
): void {
  // Match `export? KEY=VALUE` on lines or inline shell assignments.
  const assignRe = /(?:^|[\r\n\s;|&(])(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)=/g;
  let m: RegExpExecArray | null;

  while ((m = assignRe.exec(text)) !== null) {
    const rawKey = m[1];
    const eqPos = m.index + m[0].length - 1;
    if (eqPos + 1 >= text.length || text[eqPos + 1] === '=') continue;
    if (overlapsAnySpan(m.index, eqPos + 1, coveredRanges)) continue;

    // Skip URL query param assignments (`?k=v` / `&k=v`).
    const keyStart = eqPos - rawKey.length;
    if (keyStart > 0 && (text[keyStart - 1] === '?' || text[keyStart - 1] === '&')) {
      continue;
    }

    const normKey = normalizeKey(rawKey);
    let ruleId: string | undefined;

    const swEnv = compiled.softwareEnvVars.get(rawKey);
    if (swEnv) {
      ruleId = `software:${swEnv}:env:${rawKey}`;
    } else {
      const suffix = matchEnvSuffix(rawKey, compiled);
      if (suffix && !compiled.notSecretKeys.has(normKey)) {
        ruleId = `generic:env-suffix:${rawKey}`;
      } else if (!compiled.notSecretKeys.has(normKey) && compiled.genericKeys.has(normKey)) {
        ruleId = `generic:key:${normKey}`;
      }
    }

    if (!ruleId) continue;

    // Extract RHS value up to whitespace / comment / closing delimiter, or inside quotes.
    let valStart = eqPos + 1;
    let valEnd = valStart;
    let val = '';

    const firstCh = text[valStart];
    if (firstCh === '"' || firstCh === "'") {
      valStart += 1;
      let i = valStart;
      while (i < text.length && text[i] !== '\n' && text[i] !== '\r') {
        if (firstCh === '"' && text[i] === '\\' && i + 1 < text.length) {
          val += text[i + 1];
          i += 2;
          continue;
        }
        if (text[i] === firstCh) break;
        val += text[i];
        i++;
      }
      if (i < text.length && text[i] === firstCh) {
        valEnd = i;
      } else {
        // Unclosed quote: take through end of line without retreating onto the opening quote.
        valEnd = i;
        val = text.slice(valStart, valEnd);
      }
    } else {
      if (text.startsWith('{{', valStart)) {
        const closeIdx = text.indexOf('}}', valStart + 2);
        const nlIdx = text.indexOf('\n', valStart);
        if (closeIdx !== -1 && (nlIdx === -1 || closeIdx < nlIdx)) {
          valEnd = closeIdx + 2;
          val = text.slice(valStart, valEnd);
        }
      }
      if (text.startsWith('${', valStart)) {
        const expansion = scanParameterExpansions(text.slice(valStart))[0];
        if (expansion?.start === 0) {
          const end = valStart + expansion.end;
          if (end === text.length || /[\s;),\]]/.test(text[end])) {
            valEnd = end;
            val = text.slice(valStart, valEnd);
          }
        }
      }
      if (valEnd === valStart) {
        let i = valStart;
        while (i < text.length && !/[\s]/.test(text[i])) {
          if (text[i] === ';' || text[i] === ')') break;
          i++;
        }
        valEnd = i;
        while (valEnd > valStart && (text[valEnd - 1] === ',' || text[valEnd - 1] === ']')) {
          valEnd--;
        }
        val = text.slice(valStart, valEnd);
      }
    }

    if (val.trim().length > 0 && valEnd > valStart && !PLACEHOLDER_RE.test(val.trim())) {
      const rawSlice = text.slice(valStart, valEnd);
      addHit({
        start: valStart,
        end: valEnd,
        value: rawSlice,
        propagateValues: val !== rawSlice ? [val] : undefined,
        layer: 'field',
        ruleId,
      });
    }
  }
}

function mapSubOffset(leaf: ParsedLeaf, subOffset: number): number {
  if (!leaf.offsetMap) {
    return leaf.start + subOffset;
  }
  const idx = Math.max(0, Math.min(subOffset, leaf.offsetMap.length - 1));
  return leaf.offsetMap[idx];
}

function pickHighestPriorityHit(hits: InternalHit[]): InternalHit {
  let best = hits[0];
  for (let i = 1; i < hits.length; i++) {
    if (LAYER_PRIORITY[hits[i].layer] > LAYER_PRIORITY[best.layer]) {
      best = hits[i];
    }
  }
  return best;
}

function mergeOverlappingHits(hits: InternalHit[], text: string): InternalHit[] {
  if (hits.length === 0) return [];
  const sorted = [...hits].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    if (a.end !== b.end) return b.end - a.end;
    return LAYER_PRIORITY[b.layer] - LAYER_PRIORITY[a.layer];
  });

  const merged: InternalHit[] = [];
  for (const h of sorted) {
    if (merged.length === 0) {
      merged.push({ ...h });
      continue;
    }
    const prev = merged[merged.length - 1];
    if (h.start < prev.end) {
      if (h.end > prev.end) {
        prev.end = h.end;
        prev.value = text.slice(prev.start, prev.end);
      }
      if (LAYER_PRIORITY[h.layer] > LAYER_PRIORITY[prev.layer]) {
        prev.layer = h.layer;
        prev.ruleId = h.ruleId;
      }
    } else {
      merged.push({ ...h });
    }
  }
  return merged;
}

function matchLeafFieldRule(
  leaf: { path: DocumentPathStep[]; rawKey?: string; normKey?: string },
  compiled: CompiledRules,
): { ruleId: string; isHeader?: string } | null {
  // 1. Structural PathRules (exempt from notSecretKeys since path provides exact context).
  for (const pr of compiled.pathRules) {
    if (matchPathSegments(pr.segments, leaf.path)) {
      return { ruleId: `software:${pr.softwareId}:path:${pr.rawPath}` };
    }
  }

  // 2. Software envVars, generic envSuffixes, and HTTP headers.
  if (leaf.rawKey) {
    const swEnv = compiled.softwareEnvVars.get(leaf.rawKey);
    if (swEnv) {
      return { ruleId: `software:${swEnv}:env:${leaf.rawKey}` };
    }
    const suffix = matchEnvSuffix(leaf.rawKey, compiled);
    if (suffix && (!leaf.normKey || !compiled.notSecretKeys.has(leaf.normKey))) {
      return { ruleId: `generic:env-suffix:${leaf.rawKey}` };
    }
    const headerLower = leaf.rawKey.trim().toLowerCase();
    if (compiled.headers.has(headerLower)) {
      return { ruleId: `generic:header:${headerLower}`, isHeader: headerLower };
    }
  }

  // 3. Generic keys (guarded by notSecretKeys).
  if (leaf.normKey && !compiled.notSecretKeys.has(leaf.normKey)) {
    if (compiled.genericKeys.has(leaf.normKey)) {
      return { ruleId: `generic:key:${leaf.normKey}` };
    }
  }

  return null;
}

function extractJsonValueSiblings(obj: { [key: string]: JsonValue }): Record<string, string> {
  const siblings: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      siblings[normalizeKey(k)] = String(v);
    }
  }
  return siblings;
}

function buildObjectScopeLower(obj: { [key: string]: JsonValue }): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    parts.push(k);
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      parts.push(String(v));
    }
  }
  return parts.join('\n').toLowerCase();
}

export function createRedactor(options: CreateRedactorOptions): Redactor {
  const compiledRules = compileRules(options.rules);
  const allFormatRules = [...options.formats, ...(options.rules.formats ?? [])];
  const compiledFormats: CompiledFormatRule[] = compileFormatRules(allFormatRules);
  const contextFormatEntries: ContextFormatEntry[] = allFormatRules
    .filter((r) => r.requireContext && r.requireContext.length > 0)
    .map((r) => ({
      requireContext: r.requireContext!.map((k) => k.toLowerCase()),
      compiled: compileFormatRules([{ ...r, requireContext: undefined }])[0],
    }));

  const statsOpts: StatisticalOptions = {
    minLength: options.statistical?.minLength ?? DEFAULT_STATISTICAL.minLength,
    maxCharsPerToken:
      options.statistical?.maxCharsPerToken ?? DEFAULT_STATISTICAL.maxCharsPerToken,
  };
  const vault = options.vault;

  function scanFormatsWithScope(
    text: string,
    lowerText: string,
    scopes: ObjectScope[],
    enclosingScopeLower?: string,
  ) {
    const hits = scanFormatRules(text, lowerText, compiledFormats, scopes);
    if (enclosingScopeLower && scopes.length === 0) {
      for (const entry of contextFormatEntries) {
        if (entry.requireContext.some((kw) => enclosingScopeLower.includes(kw))) {
          for (const fh of scanFormatRules(text, lowerText, [entry.compiled], [])) {
            hits.push(fh);
          }
        }
      }
    }
    return hits;
  }

  function isEligibleHit(h: InternalHit, handleSpans: Span[]): boolean {
    if (h.start >= h.end) return false;
    const trimmed = h.value.trim();
    if (trimmed.length === 0) return false;
    if (trimmed === HANDLE_PREFIX || HANDLE_EXACT_RE.test(trimmed)) return false;
    if (PLACEHOLDER_RE.test(trimmed)) return false;
    if (overlapsAnySpan(h.start, h.end, handleSpans)) return false;
    return true;
  }

  function createHitCollector(text: string, handleSpans: Span[]) {
    const rawHits: InternalHit[] = [];
    const expansions = scanParameterExpansions(text);
    const emit = (h: InternalHit) => {
      if (isEligibleHit(h, handleSpans)) rawHits.push(h);
    };
    // isFragment marks a span that was cut out of a longer candidate: it has not earned the
    // rule-file identifier exemptions, which describe complete tokens.
    const tryStatistical = (start: number, end: number, isFragment = false) => {
      const value = text.slice(start, end);
      const result = evaluateStatisticalCandidate(value, {
        isAssignmentRhs: true,
        statsOpts,
        notSecretFormats: compiledRules.notSecretFormats,
        isFragment,
      });
      if (result) emit({ start, end, value, layer: 'statistical', ruleId: result.ruleId });
    };
    const addHit = (h: InternalHit) => {
      if (h.layer === 'field') {
        const expansion = expansions.find((s) => s.start >= h.start && s.end <= h.end &&
          text.slice(h.start, s.start).trim() === '' && text.slice(s.end, h.end).trim() === '');
        if (expansion) {
          if (expansion.fallback) {
            const { start, end } = expansion.fallback;
            const value = text.slice(start, end);
            // Keep both projections if the surrounding scalar was decoded by the parser.
            const decoded = h.propagateValues?.flatMap((decodedValue) => {
              const [ref] = scanParameterExpansions(decodedValue);
              return ref?.fallback ? [decodedValue.slice(ref.fallback.start, ref.fallback.end)] : [];
            });
            emit({ ...h, start, end, value, propagateValues: decoded });
          }
          return;
        }
      }
      if (h.ruleId === 'statistical:bpe-te') {
        let cursor = h.start;
        for (const expansion of expansions) {
          if (cursor >= expansion.end || h.end <= expansion.start) continue;
          if (cursor < expansion.start) tryStatistical(cursor, expansion.start, true);
          cursor = expansion.end;
        }
        if (cursor !== h.start) {
          if (cursor < h.end) tryStatistical(cursor, h.end, true);
          return;
        }
      }
      emit(h);
    };
    const scanFallbacks = (skipSpans: Span[]) => {
      for (const { fallback } of expansions) {
        if (fallback && !overlapsAnySpan(fallback.start, fallback.end, skipSpans)) {
          tryStatistical(fallback.start, fallback.end);
        }
      }
    };
    return { rawHits, addHit, scanFallbacks };
  }

  function collectDetectionHits(
    text: string,
    depth: number,
    handleSpans: Span[],
    enclosingScopeLower?: string,
  ): InternalHit[] {
    const { rawHits, addHit, scanFallbacks } = createHitCollector(text, handleSpans);

    const notSecretSpans = collectSkipSpans(text, compiledRules.notSecretFormats);
    const placeholderSpans = collectPlaceholderSpans(text);
    const skipSpans: Span[] = [...handleSpans, ...notSecretSpans, ...placeholderSpans];
    scanFallbacks(skipSpans);

    // Step 1: Parse structured documents (JSON, INI/TOML, YAML).
    const doc = parseStructuredDocuments(text);
    const scopes: ObjectScope[] = doc?.scopes ?? [];
    const completeCovered: Span[] =
      doc && doc.complete
        ? doc.coveredRanges.map(([s, e]) => ({ start: s, end: e }))
        : [];
    const leafSpans: Span[] = [];

    if (doc) {
      for (const leaf of doc.leaves) {
        if (leaf.start < leaf.end) {
          leafSpans.push({ start: leaf.start, end: leaf.end });
        }
        if (leaf.valueKind === 'null' || leaf.valueKind === 'boolean') {
          continue;
        }

        const rawLeafText = text.slice(leaf.start, leaf.end);

        const fieldMatch = matchLeafFieldRule(leaf, compiledRules);
        if (fieldMatch) {
          if (leaf.value.trim().length === 0) continue;
          if (PLACEHOLDER_RE.test(leaf.value.trim())) continue;
          if (fieldMatch.isHeader && leaf.valueKind === 'string') {
            if (leaf.unmappedSource) {
              const headerSubHits: InternalHit[] = [];
              emitHeaderValueHits(
                fieldMatch.isHeader,
                leaf.value,
                0,
                fieldMatch.ruleId,
                (hh) => {
                  if (isEligibleHit(hh, [])) headerSubHits.push(hh);
                },
              );
              if (headerSubHits.length > 0) {
                addHit({
                  start: leaf.start,
                  end: leaf.end,
                  value: rawLeafText,
                  propagateValues: headerSubHits.map((hh) => hh.value),
                  layer: 'field',
                  ruleId: fieldMatch.ruleId,
                });
              }
            } else if (leaf.offsetMap) {
              emitHeaderValueHits(
                fieldMatch.isHeader,
                leaf.value,
                0,
                fieldMatch.ruleId,
                (hh) => {
                  const ms = mapSubOffset(leaf, hh.start);
                  const me = mapSubOffset(leaf, hh.end);
                  if (me > ms) {
                    const rawSlice = text.slice(ms, me);
                    addHit({
                      start: ms,
                      end: me,
                      value: rawSlice,
                      propagateValues: rawSlice !== hh.value ? [hh.value] : undefined,
                      layer: 'field',
                      ruleId: hh.ruleId,
                    });
                  }
                },
              );
            } else {
              emitHeaderValueHits(
                fieldMatch.isHeader,
                leaf.value,
                leaf.start,
                fieldMatch.ruleId,
                addHit,
              );
            }
          } else {
            addHit({
              start: leaf.start,
              end: leaf.end,
              value: rawLeafText,
              propagateValues: rawLeafText !== leaf.value ? [leaf.value] : undefined,
              layer: 'field',
              ruleId: fieldMatch.ruleId,
            });
          }
          continue;
        }

        if (leaf.valueKind !== 'string' || leaf.value.length === 0) continue;

        // Multi-word or embedded-structured string leaves (e.g. JSON inside JSON or stderr logs).
        const trimmedVal = leaf.value.trimStart();
        const looksEmbeddedJson =
          (trimmedVal.startsWith('{') || trimmedVal.startsWith('[')) &&
          trimmedVal.includes(':');
        const looksEmbeddedAssign =
          leaf.value.includes('=') &&
          !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(leaf.value) &&
          /[A-Za-z0-9_-]=[^=]/.test(leaf.value);
        if (/\s/.test(leaf.value) || looksEmbeddedJson || looksEmbeddedAssign) {
          if (depth < 2) {
            const subHandles = collectExistingHandleSpans(leaf.value);
            const subHits = collectDetectionHits(leaf.value, depth + 1, subHandles);
            if (subHits.length > 0) {
              if (leaf.unmappedSource) {
                const best = pickHighestPriorityHit(subHits);
                const propVals: string[] = [];
                for (const sh of subHits) {
                  propVals.push(sh.value);
                  if (sh.propagateValues) propVals.push(...sh.propagateValues);
                }
                addHit({
                  start: leaf.start,
                  end: leaf.end,
                  value: rawLeafText,
                  propagateValues: propVals,
                  layer: best.layer,
                  ruleId: best.ruleId,
                });
              } else {
                for (const sh of subHits) {
                  const mappedStart = mapSubOffset(leaf, sh.start);
                  const mappedEnd = mapSubOffset(leaf, sh.end);
                  if (mappedEnd > mappedStart) {
                    const rawSlice = text.slice(mappedStart, mappedEnd);
                    const propVals = sh.propagateValues
                      ? [sh.value, ...sh.propagateValues]
                      : rawSlice !== sh.value
                        ? [sh.value]
                        : undefined;
                    addHit({
                      start: mappedStart,
                      end: mappedEnd,
                      value: rawSlice,
                      propagateValues: propVals,
                      layer: sh.layer,
                      ruleId: sh.ruleId,
                    });
                  }
                }
              }
            }
          }
          continue;
        }

        // Single-token string leaf: check URL first, then statistical/format/UUID.
        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(leaf.value)) {
          const { hits: urlHits } = scanUrls(
            leaf.value,
            compiledRules,
            statsOpts,
            [],
          );
          const fmtHits =
            leaf.offsetMap || leaf.unmappedSource
              ? scanFormatRules(leaf.value, leaf.value.toLowerCase(), compiledFormats, [])
              : [];

          const combinedSubHits: InternalHit[] = [
            ...urlHits.map((uh) => ({
              start: uh.start,
              end: uh.end,
              value: uh.value,
              layer: uh.layer as DetectionLayer,
              ruleId: uh.ruleId,
            })),
            ...fmtHits.map((fh) => ({
              start: fh.start,
              end: fh.end,
              value: fh.value,
              layer: 'format' as DetectionLayer,
              ruleId: fh.ruleId,
            })),
          ].filter((sh) => isEligibleHit(sh, []));

          if (combinedSubHits.length > 0) {
            if (leaf.unmappedSource) {
              const best = pickHighestPriorityHit(combinedSubHits);
              addHit({
                start: leaf.start,
                end: leaf.end,
                value: rawLeafText,
                propagateValues: combinedSubHits.map((sh) => sh.value),
                layer: best.layer,
                ruleId: best.ruleId,
              });
            } else {
              for (const sh of combinedSubHits) {
                const mappedStart = mapSubOffset(leaf, sh.start);
                const mappedEnd = mapSubOffset(leaf, sh.end);
                if (mappedEnd > mappedStart) {
                  const rawSlice = text.slice(mappedStart, mappedEnd);
                  addHit({
                    start: mappedStart,
                    end: mappedEnd,
                    value: rawSlice,
                    propagateValues: rawSlice !== sh.value ? [sh.value] : undefined,
                    layer: sh.layer,
                    ruleId: sh.ruleId,
                  });
                }
              }
            }
          }
          continue;
        }

        const fmtHits =
          leaf.offsetMap || leaf.unmappedSource
            ? scanFormatRules(leaf.value, leaf.value.toLowerCase(), compiledFormats, [])
            : [];
        const canStat = !overlapsAnySpan(leaf.start, leaf.end, skipSpans);

        if (leaf.unmappedSource) {
          const statRes = canStat
            ? evaluateStatisticalCandidate(leaf.value, {
                isAssignmentRhs: false,
                statsOpts,
                notSecretFormats: compiledRules.notSecretFormats,
              })
            : null;
          const subHits: InternalHit[] = [
            ...(statRes
              ? [
                  {
                    start: 0,
                    end: leaf.value.length,
                    value: leaf.value,
                    layer: 'statistical' as DetectionLayer,
                    ruleId: statRes.ruleId,
                  },
                ]
              : []),
            ...fmtHits.map((fh) => ({
              start: fh.start,
              end: fh.end,
              value: fh.value,
              layer: 'format' as DetectionLayer,
              ruleId: fh.ruleId,
            })),
          ].filter((sh) => isEligibleHit(sh, []));

          if (subHits.length > 0) {
            const best = pickHighestPriorityHit(subHits);
            addHit({
              start: leaf.start,
              end: leaf.end,
              value: rawLeafText,
              propagateValues: subHits.map((sh) => sh.value),
              layer: best.layer,
              ruleId: best.ruleId,
            });
          }
        } else {
          // Always project decoded format hits independently, then combine with statistical hits.
          for (const fh of fmtHits) {
            const ms = mapSubOffset(leaf, fh.start);
            const me = mapSubOffset(leaf, fh.end);
            if (me > ms) {
              const rawSlice = text.slice(ms, me);
              addHit({
                start: ms,
                end: me,
                value: rawSlice,
                propagateValues: rawSlice !== fh.value ? [fh.value] : undefined,
                layer: 'format',
                ruleId: fh.ruleId,
              });
            }
          }

          if (canStat) {
            // A leaf holding several source tokens (a regex literal, a code snippet) is scored
            // per decoded run between structural delimiters, mapping half-open bounds back.
            if (isStructuralFragment(leaf.value)) {
              const runs = splitStructuralRuns(leaf.value);
              const wholeExempt = matchesNotSecretShape(leaf.value, compiledRules.notSecretFormats);
              for (const run of wholeExempt ? [] : runs) {
                const start = mapSubOffset(leaf, run.start);
                const end = mapSubOffset(leaf, run.end);
                if (end <= start) continue;
                const decodedRun = leaf.value.slice(run.start, run.end);
                const res = evaluateStatisticalCandidate(decodedRun, {
                  isAssignmentRhs: false,
                  statsOpts,
                  notSecretFormats: compiledRules.notSecretFormats,
                  isFragment: runs.length > 1,
                });
                if (res) {
                  const rawSlice = text.slice(start, end);
                  addHit({
                    start,
                    end,
                    value: rawSlice,
                    propagateValues: rawSlice !== decodedRun ? [decodedRun] : undefined,
                    layer: 'statistical',
                    ruleId: res.ruleId,
                  });
                }
              }
            } else {
              const statRes = evaluateStatisticalCandidate(leaf.value, {
                isAssignmentRhs: false,
                statsOpts,
                notSecretFormats: compiledRules.notSecretFormats,
              });
              if (statRes) {
                addHit({
                  start: leaf.start,
                  end: leaf.end,
                  value: rawLeafText,
                  propagateValues: rawLeafText !== leaf.value ? [leaf.value] : undefined,
                  layer: 'statistical',
                  ruleId: statRes.ruleId,
                });
              }
            }
          }
        }
      }
    }

    // Step 2: Line-level HTTP headers, assignments, and command-bound CLI flags.
    scanHttpHeadersInText(text, compiledRules, addHit);
    const assignSkipSpans: Span[] = [
      ...rawHits.map((h) => ({ start: h.start, end: h.end })),
      ...(doc?.kind === 'ini' ? leafSpans : []),
    ];
    scanTextAssignments(text, compiledRules, assignSkipSpans, addHit);
    for (const ch of scanCliFlags(text, compiledRules.cliFlags, compiledRules.headers)) {
      addHit({
        start: ch.start,
        end: ch.end,
        value: ch.value,
        layer: 'field',
        ruleId: ch.ruleId,
      });
    }

    // Step 3: Format rules (gitleaks + custom formats).
    const lowerText = text.toLowerCase();
    for (const fh of scanFormatsWithScope(text, lowerText, scopes, enclosingScopeLower)) {
      addHit({
        start: fh.start,
        end: fh.end,
        value: fh.value,
        layer: 'format',
        ruleId: fh.ruleId,
      });
    }


    // Step 4: URLs & unstructured statistical candidates outside cleanly parsed complete docs.
    const unstructSkipSpans: Span[] = [...skipSpans, ...completeCovered];
    const { hits: urlHits, urlRanges } = scanUrls(
      text,
      compiledRules,
      statsOpts,
      unstructSkipSpans,
    );
    for (const uh of urlHits) {
      addHit({
        start: uh.start,
        end: uh.end,
        value: uh.value,
        layer: uh.layer,
        ruleId: uh.ruleId,
      });
    }

    const fragmentSkipSpans: Span[] = [
      ...unstructSkipSpans,
      ...urlRanges,
      ...leafSpans,
    ];
    for (const sh of scanUnstructuredCandidates(
      text,
      compiledRules,
      statsOpts,
      fragmentSkipSpans,
    )) {
      addHit({
        start: sh.start,
        end: sh.end,
        value: sh.value,
        layer: sh.layer,
        ruleId: sh.ruleId,
      });
    }

    return rawHits;
  }

  function detectJsonLeafHits(
    str: string,
    path: DocumentPathStep[],
    rawKey: string | undefined,
    normKey: string | undefined,
    enclosingScopeLower: string | undefined,
    handleSpans: Span[],
    placeholderSpans: Span[],
  ): InternalHit[] {
    const { rawHits, addHit, scanFallbacks } = createHitCollector(str, handleSpans);

    const fieldMatch = matchLeafFieldRule({ path, rawKey, normKey }, compiledRules);
    if (fieldMatch) {
      if (str.trim().length === 0) return rawHits;
      if (PLACEHOLDER_RE.test(str.trim())) return rawHits;
      if (fieldMatch.isHeader) {
        emitHeaderValueHits(fieldMatch.isHeader, str, 0, fieldMatch.ruleId, addHit);
      } else {
        addHit({
          start: 0,
          end: str.length,
          value: str,
          layer: 'field',
          ruleId: fieldMatch.ruleId,
        });
      }
      return rawHits;
    }

    if (str.length === 0) return rawHits;

    const trimmedVal = str.trimStart();
    const looksEmbeddedJson =
      (trimmedVal.startsWith('{') || trimmedVal.startsWith('[')) &&
      trimmedVal.includes(':');
    const looksEmbeddedAssign =
      str.includes('=') &&
      !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(str) &&
      /[A-Za-z0-9_-]=[^=]/.test(str);

    if (/\s/.test(str) || looksEmbeddedJson || looksEmbeddedAssign) {
      for (const sh of collectDetectionHits(str, 1, handleSpans, enclosingScopeLower)) {
        addHit(sh);
      }
      return rawHits;
    }

    const notSecretSpans = collectSkipSpans(str, compiledRules.notSecretFormats);
    const skipSpans: Span[] = [...handleSpans, ...notSecretSpans, ...placeholderSpans];
    scanFallbacks(skipSpans);

    const lowerStr = str.toLowerCase();
    for (const fh of scanFormatsWithScope(str, lowerStr, [], enclosingScopeLower)) {
      addHit({
        start: fh.start,
        end: fh.end,
        value: fh.value,
        layer: 'format',
        ruleId: fh.ruleId,
      });
    }


    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(str)) {
      const { hits: urlHits } = scanUrls(str, compiledRules, statsOpts, []);
      for (const uh of urlHits) {
        addHit({
          start: uh.start,
          end: uh.end,
          value: uh.value,
          layer: uh.layer,
          ruleId: uh.ruleId,
        });
      }
      return rawHits;
    }

    if (!overlapsAnySpan(0, str.length, skipSpans)) {
      for (const sh of collectStatisticalRunHits(str, 0, str, compiledRules, statsOpts, false)) {
        addHit({
          start: sh.start,
          end: sh.end,
          value: sh.value,
          layer: 'statistical',
          ruleId: sh.ruleId,
        });
      }
    }

    return rawHits;
  }

  /**
   * Return the normalized keys of Host-verified attachment reference fields on this object,
   * so only the attachment identity and verified metadata stay verbatim while sibling fields
   * (such as credentials or URLs) are still scanned.
   */
  function protectedAttachmentRefKeys(obj: { [key: string]: JsonValue }): Set<string> | undefined {
    let hasValidId = false;
    let hasMediaType = false;
    let hasBytes = false;
    let hasWidth = false;
    let hasHeight = false;
    for (const [k, v] of Object.entries(obj)) {
      const nk = normalizeKey(k);
      if (nk === ATTACHMENT_ID_KEY && typeof v === 'string' && ATTACHMENT_ID_VALUE_RE.test(v)) {
        hasValidId = true;
      } else if (nk === 'media_type' && typeof v === 'string' && IMAGE_REF_MEDIA_TYPES.has(v)) {
        hasMediaType = true;
      } else if (nk === 'bytes' && typeof v === 'number') {
        hasBytes = true;
      } else if (nk === 'width' && typeof v === 'number') {
        hasWidth = true;
      } else if (nk === 'height' && typeof v === 'number') {
        hasHeight = true;
      }
    }
    if (!hasValidId) return undefined;
    const keys = new Set<string>([ATTACHMENT_ID_KEY]);
    if (hasMediaType) keys.add('media_type');
    if (hasBytes) keys.add('bytes');
    if (hasWidth) keys.add('width');
    if (hasHeight) keys.add('height');
    // FileAttachmentRef verifies `name` (`ref.name === fileLeafName(ref.name)`), whereas
    // ImageAttachmentRef preserves `name` as unverified display text.
    if (!hasMediaType && !hasWidth && !hasHeight && hasBytes) {
      keys.add('name');
    }
    return keys;
  }

  function collectJsonValueTargets(
    node: JsonValue,
    path: DocumentPathStep[],
    rawKey: string | undefined,
    normKey: string | undefined,
    enclosingScopeLower: string | undefined,
    targets: JsonLeafTarget[],
    protectedRef = false,
  ): void {
    if (typeof node === 'string') {
      const handleSpans = collectExistingHandleSpans(node);
      const placeholderSpans = collectPlaceholderSpans(node);
      const digestSpans = collectDigestContextSpans(node, compiledRules);
      const hits = protectedRef
        ? []
        : detectJsonLeafHits(
            node,
            path,
            rawKey,
            normKey,
            enclosingScopeLower,
            handleSpans,
            placeholderSpans,
          );
      targets.push({
        text: node,
        handleSpans,
        placeholderSpans,
        digestSpans,
        ...(protectedRef ? { protectedRef: true as const } : {}),
        hits,
      });
      return;
    }

    // Booleans are never credentials; masking `true` would also propagate to every `true` in the result.
    if (typeof node === 'number') {
      const text = String(node);
      const field = protectedRef
        ? undefined
        : matchLeafFieldRule({ path, rawKey, normKey }, compiledRules);
      const hits: InternalHit[] = field
        ? [{ start: 0, end: text.length, value: text, layer: 'field', ruleId: field.ruleId }]
        : [];
      targets.push({
        text,
        nonString: true,
        handleSpans: [],
        placeholderSpans: [],
        digestSpans: [],
        ...(protectedRef ? { protectedRef: true as const } : {}),
        hits,
      });
      return;
    }

    if (Array.isArray(node)) {
      for (const item of node) {
        const itemSiblings =
          item !== null && typeof item === 'object' && !Array.isArray(item)
            ? extractJsonValueSiblings(item)
            : undefined;
        const step: DocumentPathStep = { kind: 'elem', siblings: itemSiblings };
        collectJsonValueTargets(
          item,
          [...path, step],
          rawKey,
          normKey,
          enclosingScopeLower,
          targets,
          false,
        );
      }
      return;
    }

    if (node !== null && typeof node === 'object') {
      const objScopeLower = buildObjectScopeLower(node);
      const protectedKeys = protectedAttachmentRefKeys(node);
      for (const [k, v] of Object.entries(node)) {
        if (v === undefined) continue;
        const nk = normalizeKey(k);
        const childSiblings =
          v !== null && typeof v === 'object' && !Array.isArray(v)
            ? extractJsonValueSiblings(v)
            : undefined;
        const step: DocumentPathStep = {
          kind: 'prop',
          normKey: nk,
          siblings: childSiblings,
        };
        const isProtectedScalar =
          protectedKeys !== undefined &&
          protectedKeys.has(nk) &&
          (typeof v === 'string' || typeof v === 'number');
        collectJsonValueTargets(
          v,
          [...path, step],
          k,
          nk,
          objScopeLower,
          targets,
          isProtectedScalar,
        );
      }
    }
  }

  function projectJsonValue(
    node: JsonValue,
    replacements: (string | undefined)[],
    cursor: { idx: number },
  ): JsonValue {
    if (typeof node === 'string' || typeof node === 'number') {
      const next = replacements[cursor.idx++];
      return next !== undefined ? next : node;
    }

    if (Array.isArray(node)) {
      let changed = false;
      const out: JsonValue[] = new Array(node.length);
      for (let i = 0; i < node.length; i++) {
        const proj = projectJsonValue(node[i], replacements, cursor);
        if (proj !== node[i]) changed = true;
        out[i] = proj;
      }
      return changed ? out : node;
    }

    if (node !== null && typeof node === 'object') {
      let changed = false;
      const entries = Object.entries(node).map(([k, v]) => {
        if (v === undefined) return [k, v] as const;
        const proj = projectJsonValue(v, replacements, cursor);
        if (proj !== v) changed = true;
        return [k, proj] as const;
      });
      return changed ? Object.fromEntries(entries) : node;
    }

    return node;
  }

  const sessionValues = new Map<string | undefined, Set<string>>();
  const globalConfidence = new Map<string, boolean>();

  function isReservedPropagationValue(value: string): boolean {
    const trimmed = value.trim();
    return value.includes(HANDLE_PREFIX) || PLACEHOLDER_RE.test(trimmed) ||
      /^v?\d{1,3}(?:\.\d{1,3}){1,2}$/.test(trimmed) || collectPlaceholderSpans(value).length !== 0;
  }

  function isCommonWord(value: string): boolean {
    if (!/^(?:[A-Z]?[a-z]+|[A-Z]+)$/.test(value)) return false;
    const lower = value.toLowerCase();
    const tokens = Math.min(getCl100kTokenCount(lower), getCl100kTokenCount(' ' + lower));
    return tokens === 1 || lower.length / tokens >= 2.5;
  }

  // Values learned in an earlier session are propagated only when the current detector
  // would still flag them on their own: same length floor, same exemptions and negative
  // evidence (DSH and provider identifiers, npm names, versioned names, paths, code
  // identifiers, placeholders). Otherwise a value that was misjudged by an older build
  // keeps spreading into every session forever. Statistical propagation also requires a
  // single compact value: a stored slice that spans several source tokens (quotes,
  // brackets, separators) is a fragment of text, not a credential.
  function isGlobalCandidate(value: string): boolean {
    const cached = globalConfidence.get(value);
    if (cached !== undefined) return cached;
    // The statistical branch reuses the configured statistical options, so a value the current
    // detector would not flag on its own is never propagated. The format branch keeps the
    // historical short-value floor: a stored value that fully matches a credential format
    // stays sensitive regardless of its length.
    const eligible = value.length >= MIN_GLOBAL_PROPAGATE_LEN && !isReservedPropagationValue(value) &&
      !isCommonWord(value) && (
        (!isStructuralFragment(value) &&
          evaluateStatisticalCandidate(value, {
            isAssignmentRhs: false,
            statsOpts,
            notSecretFormats: compiledRules.notSecretFormats,
          }) !== null) ||
        scanFormatsWithScope(value, value.toLowerCase(), [])
          .some((h) => h.start === 0 && h.end === value.length)
      );
    globalConfidence.set(value, eligible);
    return eligible;
  }

  function addSessionCandidates(hits: InternalHit[], learned: Set<string>): void {
    for (const { value, propagateValues } of hits) {
      for (const candidate of [value, ...(propagateValues ?? [])]) {
        if (candidate.length >= MIN_SESSION_PROPAGATE_LEN &&
          !isReservedPropagationValue(candidate) && !isCommonWord(candidate)) {
          learned.add(candidate);
        }
      }
    }
  }

  function applyKnownPropagation(
    text: string,
    hits: InternalHit[],
    handleSpans: Span[],
    placeholderSpans: Span[],
    digestSpans: Span[],
    sortedKnown: string[],
  ): void {
    if (text.length === 0 || sortedKnown.length === 0) return;
    const existingHitSpans: Span[] = hits.map((h) => ({ start: h.start, end: h.end }));

    for (const secret of sortedKnown) {
      let searchFrom = 0;
      while (true) {
        const idx = text.indexOf(secret, searchFrom);
        if (idx === -1) break;
        const end = idx + secret.length;
        if (
          !overlapsAnySpan(idx, end, handleSpans) &&
          !overlapsAnySpan(idx, end, placeholderSpans) &&
          !overlapsAnySpan(idx, end, digestSpans) &&
          !isCoveredByAnySpan(idx, end, existingHitSpans)
        ) {
          hits.push({
            start: idx,
            end,
            value: secret,
            layer: 'known',
            ruleId: 'known:vault',
          });
          existingHitSpans.push({ start: idx, end });
        }
        searchFrom = idx + 1;
      }
    }
  }

  function projectTextHits(
    text: string,
    hits: InternalHit[],
    allHits: Hit[],
  ): string {
    const merged = mergeOverlappingHits(hits, text);
    if (merged.length === 0) return text;

    let out = '';
    let cursor = 0;
    for (const h of merged) {
      out += text.slice(cursor, h.start);
      const valForVault = text.slice(h.start, h.end);
      const id = vault.put(valForVault);
      out += `[::redaction__${id}]`;
      cursor = h.end;
      allHits.push({
        start: h.start,
        end: h.end,
        layer: h.layer,
        ruleId: h.ruleId,
      });
    }
    out += text.slice(cursor);
    return out;
  }

  function redactResult(
    parts: ResultParts,
    redactOptions?: RedactOptions,
  ): { parts: ResultParts; hits: Hit[]; changedScalarType?: true } {
    const allHits: Hit[] = [];
    let outTexts: string[] | undefined;

    const sessionId = redactOptions?.sessionId;
    const learned = sessionValues.get(sessionId) ?? new Set<string>();
    for (const original of redactOptions?.restoredValues ?? []) {
      if (original.length >= MIN_SESSION_PROPAGATE_LEN && original.trim().length > 0 &&
        !isReservedPropagationValue(original)) {
        learned.add(original);
      }
    }
    const rememberSession = () => {
      if (learned.size > 0) sessionValues.set(sessionId, learned);
    };

    // Whole-file rule applies to text parts when filePath matches.
    if (redactOptions?.filePath) {
      for (const wf of compiledRules.wholeFiles) {
        if (wf.match(redactOptions.filePath)) {
          outTexts = parts.texts.map((text) => {
            const handleSpans = collectExistingHandleSpans(text);
            const hits: InternalHit[] = [];
            const addSpan = (start: number, end: number) => {
              const [lead, tail] = findTrimmedBounds(text.slice(start, end));
              const hit: InternalHit = {
                start: start + lead,
                end: start + tail,
                value: text.slice(start + lead, start + tail),
                layer: 'field',
                ruleId: `software:${wf.softwareId}:wholeFile`,
              };
              if (isEligibleHit(hit, handleSpans)) hits.push(hit);
            };
            let cursor = 0;
            for (const handle of handleSpans) {
              addSpan(cursor, handle.start);
              cursor = handle.end;
            }
            addSpan(cursor, text.length);
            addSessionCandidates(hits, learned);
            return projectTextHits(text, hits, allHits);
          });
          rememberSession();
          break;
        }
      }
    }

    if (outTexts !== undefined && parts.values.length === 0) {
      return {
        parts: { texts: outTexts, values: [] },
        hits: allHits,
      };
    }

    // Pass 1: Detect across all non-whole-file texts and all structured values.
    const textTargets =
      outTexts === undefined
        ? parts.texts.map((t) => {
            if (t.length === 0) {
              return {
                text: t,
                handleSpans: [],
                placeholderSpans: [],
                digestSpans: [],
                hits: [] as InternalHit[],
              };
            }
            const handleSpans = collectExistingHandleSpans(t);
            const placeholderSpans = collectPlaceholderSpans(t);
            const digestSpans = collectDigestContextSpans(t, compiledRules);
            const hits = collectDetectionHits(t, 0, handleSpans);
            return { text: t, handleSpans, placeholderSpans, digestSpans, hits };
          })
        : [];

    const valueLeafTargets: JsonLeafTarget[] = [];
    const valueLeafRanges: { startIdx: number; endIdx: number }[] = [];
    for (const v of parts.values) {
      const startIdx = valueLeafTargets.length;
      collectJsonValueTargets(v, [], undefined, undefined, undefined, valueLeafTargets);
      valueLeafRanges.push({ startIdx, endIdx: valueLeafTargets.length });
    }

    // Short, contextual values are learned only within the session that detected them.
    for (const tt of textTargets) addSessionCandidates(tt.hits, learned);
    for (const lt of valueLeafTargets) addSessionCandidates(lt.hits, learned);
    rememberSession();

    const knownSet = new Set(learned);
    for (const v of vault.values()) {
      if (isGlobalCandidate(v)) knownSet.add(v);
    }

    // Pass 2: Known-value propagation and replacement projection across every part.
    const sortedKnown = [...knownSet].sort((a, b) => b.length - a.length);

    if (outTexts === undefined) {
      outTexts = textTargets.map((tt) => {
        applyKnownPropagation(tt.text, tt.hits, tt.handleSpans, tt.placeholderSpans, tt.digestSpans, sortedKnown);
        return projectTextHits(tt.text, tt.hits, allHits);
      });
    }

    let changedScalarType = false;
    const leafReplacements: (string | undefined)[] = valueLeafTargets.map((lt) => {
      if (lt.protectedRef) {
        lt.hits.length = 0;
        return undefined;
      }
      if (!lt.nonString) {
        applyKnownPropagation(lt.text, lt.hits, lt.handleSpans, lt.placeholderSpans, lt.digestSpans, sortedKnown);
      } else {
        if (lt.hits.length === 0 && knownSet.has(lt.text)) {
          lt.hits.push({ start: 0, end: lt.text.length, value: lt.text, layer: 'known', ruleId: 'known:vault' });
        }
        if (lt.hits.length > 0) changedScalarType = true;
      }
      const projected = projectTextHits(lt.text, lt.hits, allHits);
      return projected !== lt.text ? projected : undefined;
    });

    const outValues: JsonValue[] = parts.values.map((v, vi) => {
      const range = valueLeafRanges[vi];
      let anyChanged = false;
      for (let i = range.startIdx; i < range.endIdx; i++) {
        if (leafReplacements[i] !== undefined) {
          anyChanged = true;
          break;
        }
      }
      if (!anyChanged) return v;
      return projectJsonValue(v, leafReplacements, { idx: range.startIdx });
    });

    return {
      parts: { texts: outTexts, values: outValues },
      ...(changedScalarType ? { changedScalarType: true as const } : {}),
      hits: allHits,
    };
  }

  function redact(text: string, redactOptions?: RedactOptions): RedactResult {
    const res = redactResult({ texts: [text], values: [] }, redactOptions);
    return { text: res.parts.texts[0] ?? '', hits: res.hits };
  }

  return {
    redact,
    redactResult,
    releaseSession(sessionId: string) {
      sessionValues.delete(sessionId);
    },
    restore(text: string) {
      return restoreText(text, vault);
    },
  };
}
