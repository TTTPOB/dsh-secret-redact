import { isMap, isPair, isScalar, isSeq, parseAllDocuments } from 'yaml';
import type { ObjectScope } from './format.ts';
import { normalizeKey } from './rules.ts';
import type { DocumentPathStep } from './rules.ts';

export interface ParsedLeaf {
  path: DocumentPathStep[];
  rawKey?: string;
  normKey?: string;
  start: number;
  end: number;
  value: string;
  valueKind: 'string' | 'number' | 'boolean' | 'null';
  quoted: boolean;
  /** Maps decoded string index i (0..value.length) to raw UTF-16 offset in source text. */
  offsetMap?: number[];
  /** True when `value` differs from `text.slice(start, end)` without an `offsetMap`. */
  unmappedSource?: boolean;
  objectId?: number;
}

export interface ParsedDocument {
  kind: 'json' | 'yaml' | 'ini';
  complete: boolean;
  leaves: ParsedLeaf[];
  scopes: ObjectScope[];
  /** Ranges of source text cleanly parsed by this structured parser. */
  coveredRanges: [number, number][];
}

// ============================================================================
// JSON Parser (RFC 8259 with exact UTF-16 offsets, offsetMap, and recovery)
// ============================================================================

type JsonAstNode =
  | {
      kind: 'string';
      start: number;
      end: number;
      innerStart: number;
      innerEnd: number;
      value: string;
      offsetMap?: number[];
    }
  | { kind: 'number'; start: number; end: number; value: string }
  | { kind: 'boolean' | 'null'; start: number; end: number; value: string }
  | {
      kind: 'object';
      id: number;
      start: number;
      end: number;
      props: { key: string; normKey: string; value: JsonAstNode }[];
    }
  | {
      kind: 'array';
      start: number;
      end: number;
      items: JsonAstNode[];
    };

class JsonOffsetParser {
  readonly text: string;
  pos: number;
  readonly endLimit: number;
  nextObjectId = 1;
  readonly scopes: ObjectScope[] = [];
  hasError = false;

  constructor(text: string, start = 0, endLimit = text.length) {
    this.text = text;
    this.pos = start;
    this.endLimit = endLimit;
  }

  skipWs(): void {
    while (this.pos < this.endLimit) {
      const c = this.text.charCodeAt(this.pos);
      if (c === 32 || c === 9 || c === 10 || c === 13) {
        this.pos++;
      } else {
        break;
      }
    }
  }

  parseValue(): JsonAstNode | null {
    this.skipWs();
    if (this.pos >= this.endLimit) {
      this.hasError = true;
      return null;
    }
    const ch = this.text[this.pos];
    if (ch === '{') return this.parseObject();
    if (ch === '[') return this.parseArray();
    if (ch === '"') return this.parseString();
    if (ch === 't' && this.text.startsWith('true', this.pos)) {
      const start = this.pos;
      this.pos += 4;
      return { kind: 'boolean', start, end: this.pos, value: 'true' };
    }
    if (ch === 'f' && this.text.startsWith('false', this.pos)) {
      const start = this.pos;
      this.pos += 5;
      return { kind: 'boolean', start, end: this.pos, value: 'false' };
    }
    if (ch === 'n' && this.text.startsWith('null', this.pos)) {
      const start = this.pos;
      this.pos += 4;
      return { kind: 'null', start, end: this.pos, value: 'null' };
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      return this.parseNumber();
    }
    this.hasError = true;
    return null;
  }

  parseString(): Extract<JsonAstNode, { kind: 'string' }> | null {
    const start = this.pos;
    if (this.text[this.pos] !== '"') {
      this.hasError = true;
      return null;
    }
    this.pos++;
    const innerStart = this.pos;
    let hasEscape = false;
    let decoded = '';
    let map: number[] | undefined;

    while (this.pos < this.endLimit) {
      const ch = this.text[this.pos];
      if (ch === '"') {
        const innerEnd = this.pos;
        this.pos++;
        if (!hasEscape) {
          return {
            kind: 'string',
            start,
            end: this.pos,
            innerStart,
            innerEnd,
            value: this.text.slice(innerStart, innerEnd),
          };
        }
        map!.push(innerEnd);
        return {
          kind: 'string',
          start,
          end: this.pos,
          innerStart,
          innerEnd,
          value: decoded,
          offsetMap: map,
        };
      }
      if (ch === '\\') {
        if (!hasEscape) {
          hasEscape = true;
          decoded = this.text.slice(innerStart, this.pos);
          map = [];
          for (let k = innerStart; k < this.pos; k++) map.push(k);
        }
        const escStart = this.pos;
        this.pos++;
        if (this.pos >= this.endLimit) {
          this.hasError = true;
          return null;
        }
        const esc = this.text[this.pos++];
        let outCh = esc;
        if (esc === '"') outCh = '"';
        else if (esc === '\\') outCh = '\\';
        else if (esc === '/') outCh = '/';
        else if (esc === 'b') outCh = '\b';
        else if (esc === 'f') outCh = '\f';
        else if (esc === 'n') outCh = '\n';
        else if (esc === 'r') outCh = '\r';
        else if (esc === 't') outCh = '\t';
        else if (esc === 'u') {
          const hex = this.text.slice(this.pos, this.pos + 4);
          if (/^[0-9a-fA-F]{4}$/.test(hex)) {
            outCh = String.fromCharCode(parseInt(hex, 16));
            this.pos += 4;
          } else {
            this.hasError = true;
            return null;
          }
        } else {
          this.hasError = true;
          return null;
        }
        for (let c = 0; c < outCh.length; c++) {
          map!.push(escStart);
        }
        decoded += outCh;
        continue;
      }
      if (ch.charCodeAt(0) < 0x20) {
        this.hasError = true;
        return null;
      }
      if (hasEscape) {
        map!.push(this.pos);
        decoded += ch;
      }
      this.pos++;
    }

    this.hasError = true;
    return null;
  }

  parseNumber(): Extract<JsonAstNode, { kind: 'number' }> | null {
    const start = this.pos;
    const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(
      this.text.slice(this.pos, this.endLimit),
    );
    if (!m) {
      this.hasError = true;
      return null;
    }
    this.pos += m[0].length;
    return { kind: 'number', start, end: this.pos, value: m[0] };
  }

  parseObject(): Extract<JsonAstNode, { kind: 'object' }> {
    const id = this.nextObjectId++;
    const start = this.pos;
    this.pos++;
    const props: { key: string; normKey: string; value: JsonAstNode }[] = [];

    this.skipWs();
    if (this.pos < this.endLimit && this.text[this.pos] === '}') {
      this.pos++;
      this.scopes.push({ id, start, end: this.pos });
      return { kind: 'object', id, start, end: this.pos, props };
    }

    while (this.pos < this.endLimit) {
      this.skipWs();
      if (this.pos >= this.endLimit) {
        this.hasError = true;
        break;
      }
      if (this.text[this.pos] === '}') {
        this.pos++;
        break;
      }
      if (this.text[this.pos] !== '"') {
        this.hasError = true;
        break;
      }
      const keyNode = this.parseString();
      if (!keyNode) break;
      this.skipWs();
      if (this.pos >= this.endLimit || this.text[this.pos] !== ':') {
        this.hasError = true;
        break;
      }
      this.pos++;
      const valNode = this.parseValue();
      if (!valNode) break;
      props.push({
        key: keyNode.value,
        normKey: normalizeKey(keyNode.value),
        value: valNode,
      });
      this.skipWs();
      if (this.pos < this.endLimit && this.text[this.pos] === ',') {
        this.pos++;
        continue;
      }
      if (this.pos < this.endLimit && this.text[this.pos] === '}') {
        this.pos++;
        break;
      }
      this.hasError = true;
      break;
    }

    const end = this.pos;
    this.scopes.push({ id, start, end });
    return { kind: 'object', id, start, end, props };
  }

  parseArray(): Extract<JsonAstNode, { kind: 'array' }> {
    const start = this.pos;
    this.pos++;
    const items: JsonAstNode[] = [];

    this.skipWs();
    if (this.pos < this.endLimit && this.text[this.pos] === ']') {
      this.pos++;
      return { kind: 'array', start, end: this.pos, items };
    }

    while (this.pos < this.endLimit) {
      const val = this.parseValue();
      if (!val) break;
      items.push(val);
      this.skipWs();
      if (this.pos < this.endLimit && this.text[this.pos] === ',') {
        this.pos++;
        continue;
      }
      if (this.pos < this.endLimit && this.text[this.pos] === ']') {
        this.pos++;
        break;
      }
      this.hasError = true;
      break;
    }

    return { kind: 'array', start, end: this.pos, items };
  }
}

function collectJsonLeaves(
  node: JsonAstNode,
  path: DocumentPathStep[],
  rawKey: string | undefined,
  normKey: string | undefined,
  objectId: number | undefined,
  out: ParsedLeaf[],
): void {
  if (node.kind === 'object') {
    const siblings = extractJsonSiblings(node);
    if (path.length > 0 && !path[path.length - 1].siblings) {
      path[path.length - 1] = { ...path[path.length - 1], siblings };
    }
    for (const p of node.props) {
      const childSiblings =
        p.value.kind === 'object' ? extractJsonSiblings(p.value) : undefined;
      const step: DocumentPathStep = {
        kind: 'prop',
        normKey: p.normKey,
        siblings: childSiblings,
      };
      collectJsonLeaves(
        p.value,
        [...path, step],
        p.key,
        p.normKey,
        node.id,
        out,
      );
    }
    return;
  }

  if (node.kind === 'array') {
    for (const item of node.items) {
      const itemSiblings =
        item.kind === 'object' ? extractJsonSiblings(item) : undefined;
      const step: DocumentPathStep = {
        kind: 'elem',
        siblings: itemSiblings,
      };
      collectJsonLeaves(item, [...path, step], rawKey, normKey, objectId, out);
    }
    return;
  }

  if (node.kind === 'string') {
    out.push({
      path,
      rawKey,
      normKey,
      start: node.innerStart,
      end: node.innerEnd,
      value: node.value,
      valueKind: 'string',
      quoted: true,
      offsetMap: node.offsetMap,
      objectId,
    });
    return;
  }

  out.push({
    path,
    rawKey,
    normKey,
    start: node.start,
    end: node.end,
    value: node.value,
    valueKind: node.kind,
    quoted: false,
    objectId,
  });
}

function extractJsonSiblings(
  obj: Extract<JsonAstNode, { kind: 'object' }>,
): Record<string, string> {
  const siblings: Record<string, string> = {};
  for (const p of obj.props) {
    if (
      p.value.kind === 'string' ||
      p.value.kind === 'number' ||
      p.value.kind === 'boolean'
    ) {
      siblings[p.normKey] = p.value.value;
    }
  }
  return siblings;
}

/**
 * Parse a JSON document or embedded JSON blocks inside unstructured text.
 */
export function parseJsonDocuments(text: string): ParsedDocument | null {
  let first = 0;
  while (first < text.length && /\s/.test(text[first])) first++;
  if (first >= text.length) return null;

  if (text[first] === '{' || text[first] === '[') {
    const parser = new JsonOffsetParser(text, first);
    const root = parser.parseValue();
    if (root && (root.kind === 'object' || root.kind === 'array')) {
      parser.skipWs();
      const complete = !parser.hasError && parser.pos === text.length;
      const leaves: ParsedLeaf[] = [];
      collectJsonLeaves(root, [], undefined, undefined, undefined, leaves);
      if (leaves.length > 0 || complete) {
        return {
          kind: 'json',
          complete,
          leaves,
          scopes: parser.scopes,
          coveredRanges: [[root.start, root.end]],
        };
      }
    }
  }

  const embeddedStartRe = /\{\s*"[^"\\\r\n]+"\s*:/g;
  const leaves: ParsedLeaf[] = [];
  const scopes: ObjectScope[] = [];
  const coveredRanges: [number, number][] = [];
  let minSearchPos = 0;
  let m: RegExpExecArray | null;

  while ((m = embeddedStartRe.exec(text)) !== null) {
    if (m.index < minSearchPos) continue;
    const parser = new JsonOffsetParser(text, m.index);
    const root = parser.parseObject();
    if (root.props.length > 0) {
      collectJsonLeaves(root, [], undefined, undefined, undefined, leaves);
      scopes.push(...parser.scopes);
      coveredRanges.push([root.start, root.end]);
      minSearchPos = root.end;
    }
  }

  if (leaves.length === 0) return null;
  return {
    kind: 'json',
    complete: false,
    leaves,
    scopes,
    coveredRanges,
  };
}

// ============================================================================
// YAML Parser (using `yaml` AST with exact scalar ranges)
// ============================================================================

function looksLikeIniOrToml(text: string, minAssignments = 2): boolean {
  const lines = text.split('\n', 40);
  let sectionHeaders = 0;
  let eqAssigns = 0;
  let yamlColons = 0;
  let otherLines = 0;
  for (const line of lines) {
    const t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith(';')) continue;
    const sec = /^\[{1,2}([^\]\r\n]+)\]{1,2}\s*(?:[#;].*)?$/.exec(t);
    if (sec && !sec[1].includes('://') && !sec[1].includes('?') && !sec[1].includes('=')) {
      sectionHeaders++;
    } else if (/^[A-Za-z0-9_."\\/-]+\s*=/.test(t)) {
      eqAssigns++;
    } else if (/^[A-Za-z0-9_."/-]+\s*:(?:\s|$)/.test(t)) {
      yamlColons++;
    } else {
      otherLines++;
    }
  }
  const hasMultilineString = text.includes('"""') || text.includes("'''");
  if (!hasMultilineString && otherLines > 0) return false;
  return (
    (sectionHeaders > 0 && eqAssigns > 0) ||
    (eqAssigns >= minAssignments && yamlColons === 0 && otherLines === 0)
  );
}

function isPlausibleYamlKey(rawKey: string): boolean {
  if (rawKey.length === 0 || rawKey.length > 80) return false;
  if (/^\d{4}[-/]\d{2}[-/]\d{2}[\sT]/.test(rawKey)) return false;
  if (/\s{2,}/.test(rawKey)) return false;
  return true;
}

const YAML_DOC_OR_FENCE_RE = /(?:^|\r?\n)(?:---(?:[ \t\r\n]|$)|```ya?ml\b)/i;
function isJsonStreamPrefix(text: string, jsonDoc: ParsedDocument): boolean {
  if (jsonDoc.coveredRanges.length === 0 || YAML_DOC_OR_FENCE_RE.test(text)) return false;
  const [firstStart, firstEnd] = jsonDoc.coveredRanges[0]!;
  let p = 0;
  while (p < firstStart && /\s/.test(text[p]!)) p++;
  if (p !== firstStart) return false;
  let next = firstEnd;
  while (next < text.length && /\s/.test(text[next]!)) next++;
  return next < text.length && (text[next] === '{' || text[next] === '[');
}

export function parseYamlDocuments(text: string): ParsedDocument | null {
  if (looksLikeIniOrToml(text)) return null;

  const prevStackTraceLimit = Error.stackTraceLimit;
  Error.stackTraceLimit = 0;
  let docs: ReturnType<typeof parseAllDocuments>;
  try {
    docs = parseAllDocuments(text, { logLevel: 'silent', prettyErrors: false });
  } finally {
    Error.stackTraceLimit = prevStackTraceLimit;
  }
  const leaves: ParsedLeaf[] = [];
  const scopes: ObjectScope[] = [];
  const coveredRanges: [number, number][] = [];
  let nextObjectId = 100000;
  let allComplete = docs.length > 0;

  for (const doc of docs) {
    if (!doc.contents || (!isMap(doc.contents) && !isSeq(doc.contents))) {
      continue;
    }
    const docHasErrors = doc.errors.length > 0;
    if (docHasErrors) allComplete = false;

    const walk = (
      node: unknown,
      path: DocumentPathStep[],
      rawKey: string | undefined,
      normKey: string | undefined,
      objectId: number | undefined,
    ): void => {
      if (isMap(node)) {
        const id = nextObjectId++;
        if (node.range) {
          scopes.push({ id, start: node.range[0], end: node.range[1] });
        }
        const siblings: Record<string, string> = {};
        for (const item of node.items) {
          if (isPair(item) && isScalar(item.key) && isScalar(item.value)) {
            const v = item.value.value;
            if (v !== null && v !== undefined && typeof v !== 'object') {
              siblings[normalizeKey(String(item.key.value))] = String(v);
            }
          }
        }
        if (path.length > 0 && !path[path.length - 1].siblings) {
          path[path.length - 1] = { ...path[path.length - 1], siblings };
        }
        for (const item of node.items) {
          if (!isPair(item) || !isScalar(item.key)) continue;
          const k = String(item.key.value);
          if (docHasErrors && !isPlausibleYamlKey(k)) continue;
          const nk = normalizeKey(k);
          let childSiblings: Record<string, string> | undefined;
          if (isMap(item.value)) {
            childSiblings = {};
            for (const sub of item.value.items) {
              if (isPair(sub) && isScalar(sub.key) && isScalar(sub.value)) {
                const sv = sub.value.value;
                if (sv !== null && sv !== undefined && typeof sv !== 'object') {
                  childSiblings[normalizeKey(String(sub.key.value))] = String(sv);
                }
              }
            }
          }
          walk(
            item.value,
            [...path, { kind: 'prop', normKey: nk, siblings: childSiblings }],
            k,
            nk,
            id,
          );
        }
        return;
      }

      if (isSeq(node)) {
        for (const item of node.items) {
          let siblings: Record<string, string> | undefined;
          if (isMap(item)) {
            siblings = {};
            for (const sub of item.items) {
              if (isPair(sub) && isScalar(sub.key) && isScalar(sub.value)) {
                const sv = sub.value.value;
                if (sv !== null && sv !== undefined && typeof sv !== 'object') {
                  siblings[normalizeKey(String(sub.key.value))] = String(sv);
                }
              }
            }
          }
          walk(item, [...path, { kind: 'elem', siblings }], rawKey, normKey, objectId);
        }
        return;
      }

      if (isScalar(node) && node.range) {
        const val = node.value;
        if (val === null || val === undefined) {
          leaves.push({
            path,
            rawKey,
            normKey,
            start: node.range[0],
            end: node.range[1],
            value: 'null',
            valueKind: 'null',
            quoted: false,
            objectId,
          });
          return;
        }
        if (typeof val === 'boolean') {
          leaves.push({
            path,
            rawKey,
            normKey,
            start: node.range[0],
            end: node.range[1],
            value: String(val),
            valueKind: 'boolean',
            quoted: false,
            objectId,
          });
          return;
        }
        if (typeof val === 'number') {
          leaves.push({
            path,
            rawKey,
            normKey,
            start: node.range[0],
            end: node.range[1],
            value: String(val),
            valueKind: 'number',
            quoted: false,
            objectId,
          });
          return;
        }

        let start = node.range[0];
        let end = node.range[1];
        let quoted = false;

        if (node.type === 'QUOTE_DOUBLE' || node.type === 'QUOTE_SINGLE') {
          const q = node.type === 'QUOTE_DOUBLE' ? '"' : "'";
          if (start < end && text[start] === q) {
            start += 1;
          }
          if (end > start && text[end - 1] === q) {
            end -= 1;
          } else if (docHasErrors) {
            // Unclosed quote in broken YAML: let fragment scanner handle the tail cleanly.
            return;
          }
          quoted = true;
        } else if (node.type === 'BLOCK_LITERAL' || node.type === 'BLOCK_FOLDED') {
          while (end > start && (text[end - 1] === '\n' || text[end - 1] === '\r')) {
            end--;
          }
          quoted = true;
        } else {
          quoted = path.length > 0;
        }

        const strVal = String(val);
        const unmappedSource = text.slice(start, end) !== strVal;
        leaves.push({
          path,
          rawKey,
          normKey,
          start,
          end,
          value: strVal,
          valueKind: 'string',
          quoted,
          unmappedSource: unmappedSource || undefined,
          objectId,
        });
      }
    };

    walk(doc.contents, [], undefined, undefined, undefined);
    if (!docHasErrors && doc.contents.range) {
      coveredRanges.push([doc.contents.range[0], doc.contents.range[1]]);
    }
  }

  if (leaves.length === 0) return null;
  return {
    kind: 'yaml',
    complete: allComplete,
    leaves,
    scopes,
    coveredRanges,
  };
}

// ============================================================================
// INI / TOML Parser (sections + key=value)
// ============================================================================

function parseSectionSteps(header: string): DocumentPathStep[] {
  const steps: DocumentPathStep[] = [];
  let i = 0;
  while (i < header.length) {
    if (header[i] === '.' || header[i] === ' ') {
      i++;
      continue;
    }
    if (header[i] === '"' || header[i] === "'") {
      const q = header[i++];
      const s = i;
      while (i < header.length && header[i] !== q) i++;
      const key = header.slice(s, i);
      if (i < header.length) i++;
      steps.push({ kind: 'prop', normKey: normalizeKey(key) });
      continue;
    }
    const s = i;
    while (i < header.length && header[i] !== '.') i++;
    const part = header.slice(s, i).trim();
    if (part.length > 0) {
      steps.push({ kind: 'prop', normKey: normalizeKey(part) });
    }
  }
  return steps;
}

function stripIniUnquotedComment(text: string, start: number, end: number): number {
  for (let i = start; i < end; i++) {
    const ch = text[i];
    if ((ch === '#' || ch === ';') && (i === start || /\s/.test(text[i - 1]))) {
      let e = i;
      while (e > start && (text[e - 1] === ' ' || text[e - 1] === '\t')) e--;
      return e;
    }
  }
  return end;
}

export function parseIniTomlDocuments(text: string, singleAssignment = false): ParsedDocument | null {
  if (!looksLikeIniOrToml(text, singleAssignment ? 1 : 2)) return null;

  interface RawEntry {
    sectionIdx: number;
    keySteps: DocumentPathStep[];
    rawKey: string;
    normKey: string;
    start: number;
    end: number;
    value: string;
    valueKind: 'string' | 'number' | 'boolean' | 'null';
    quoted: boolean;
    unmappedSource?: boolean;
  }

  interface SectionInfo {
    id: number;
    steps: DocumentPathStep[];
    start: number;
    end: number;
    siblings: Record<string, string>;
  }

  const sections: SectionInfo[] = [
    { id: 200000, steps: [], start: 0, end: text.length, siblings: {} },
  ];
  const entries: RawEntry[] = [];
  let currentSectionIdx = 0;
  let pos = 0;

  while (pos < text.length) {
    const lineStart = pos;
    let lineEnd = text.indexOf('\n', pos);
    if (lineEnd === -1) lineEnd = text.length;
    const nextPos = lineEnd < text.length ? lineEnd + 1 : lineEnd;
    let trimEnd = lineEnd;
    if (trimEnd > lineStart && text[trimEnd - 1] === '\r') trimEnd--;

    let s = lineStart;
    while (s < trimEnd && (text[s] === ' ' || text[s] === '\t')) s++;

    if (s < trimEnd && text[s] !== '#' && text[s] !== ';') {
      const lineTrimmed = text.slice(s, trimEnd);
      const secMatch = /^(\[{1,2})([^\]\r\n]+)\]{1,2}\s*(?:[#;].*)?$/.exec(lineTrimmed);
      if (secMatch) {
        sections[currentSectionIdx].end = lineStart;
        const secSteps = parseSectionSteps(secMatch[2].trim());
        if (secMatch[1] === '[[') {
          secSteps.push({ kind: 'elem' });
        }
        sections.push({
          id: 200000 + sections.length,
          steps: secSteps,
          start: lineStart,
          end: text.length,
          siblings: {},
        });
        currentSectionIdx = sections.length - 1;
        pos = nextPos;
        continue;
      }

      const eqIdx = findFirstUnquotedEquals(text, s, trimEnd);
      if (eqIdx > s) {
        let keyEnd = eqIdx;
        while (keyEnd > s && (text[keyEnd - 1] === ' ' || text[keyEnd - 1] === '\t')) {
          keyEnd--;
        }
        const rawKeySlice = text.slice(s, keyEnd);
        if (rawKeySlice.includes('://') || rawKeySlice.includes('?')) {
          pos = nextPos;
          continue;
        }
        const rawKeyPart = rawKeySlice.replace(/^["']|["']$/g, '');
        let valStart = eqIdx + 1;
        while (valStart < trimEnd && (text[valStart] === ' ' || text[valStart] === '\t')) {
          valStart++;
        }

        if (
          text.startsWith('"""', valStart) ||
          text.startsWith("'''", valStart)
        ) {
          const delim = text.slice(valStart, valStart + 3);
          const innerStart = valStart + 3;
          const closeIdx = text.indexOf(delim, innerStart);
          if (closeIdx !== -1) {
            const val = text.slice(innerStart, closeIdx);
            const keyParts = rawKeyPart.split(/[\\/]/).filter(Boolean);
            const keySteps = keyParts.map((p) => ({
              kind: 'prop' as const,
              normKey: normalizeKey(p),
            }));
            const lastRaw = keyParts[keyParts.length - 1] ?? rawKeyPart;
            const lastNorm = normalizeKey(lastRaw);
            sections[currentSectionIdx].siblings[lastNorm] = val;
            entries.push({
              sectionIdx: currentSectionIdx,
              keySteps,
              rawKey: lastRaw,
              normKey: lastNorm,
              start: innerStart,
              end: closeIdx,
              value: val,
              valueKind: 'string',
              quoted: true,
            });
            const afterClose = text.indexOf('\n', closeIdx + 3);
            pos = afterClose === -1 ? text.length : afterClose + 1;
            continue;
          }
        }

        const firstCh = text[valStart];
        if (valStart < trimEnd && (firstCh === '"' || firstCh === "'")) {
          const innerStart = valStart + 1;
          let i = innerStart;
          let unescaped = '';
          while (i < trimEnd) {
            if (firstCh === '"' && text[i] === '\\' && i + 1 < trimEnd) {
              unescaped += text[i + 1];
              i += 2;
              continue;
            }
            if (text[i] === firstCh) break;
            unescaped += text[i];
            i++;
          }
          if (i < trimEnd && text[i] === firstCh) {
            const keyParts = rawKeyPart.split(/[\\/]/).filter(Boolean);
            const keySteps = keyParts.map((p) => ({
              kind: 'prop' as const,
              normKey: normalizeKey(p),
            }));
            const lastRaw = keyParts[keyParts.length - 1] ?? rawKeyPart;
            const lastNorm = normalizeKey(lastRaw);
            sections[currentSectionIdx].siblings[lastNorm] = unescaped;
            entries.push({
              sectionIdx: currentSectionIdx,
              keySteps,
              rawKey: lastRaw,
              normKey: lastNorm,
              start: innerStart,
              end: i,
              value: unescaped,
              valueKind: 'string',
              quoted: true,
              unmappedSource: unescaped !== text.slice(innerStart, i) || undefined,
            });
            pos = nextPos;
            continue;
          }
        }

        let valEnd = stripIniUnquotedComment(text, valStart, trimEnd);
        while (valEnd > valStart && (text[valEnd - 1] === ' ' || text[valEnd - 1] === '\t')) {
          valEnd--;
        }
        if (valEnd > valStart) {
          const rawVal = text.slice(valStart, valEnd);
          const keyParts = rawKeyPart.split(/[\\/]/).filter(Boolean);
          const keySteps = keyParts.map((p) => ({
            kind: 'prop' as const,
            normKey: normalizeKey(p),
          }));
          const lastRaw = keyParts[keyParts.length - 1] ?? rawKeyPart;
          const lastNorm = normalizeKey(lastRaw);
          let valueKind: ParsedLeaf['valueKind'] = 'string';
          if (rawVal === 'true' || rawVal === 'false') valueKind = 'boolean';
          else if (/^-?\d+(?:\.\d+)?$/.test(rawVal)) valueKind = 'number';

          sections[currentSectionIdx].siblings[lastNorm] = rawVal;
          entries.push({
            sectionIdx: currentSectionIdx,
            keySteps,
            rawKey: lastRaw,
            normKey: lastNorm,
            start: valStart,
            end: valEnd,
            value: rawVal,
            valueKind,
            quoted: false,
          });
        }
      }
    }

    pos = nextPos;
  }

  if (entries.length === 0) return null;

  const leaves: ParsedLeaf[] = entries.map((e) => {
    const sec = sections[e.sectionIdx];
    const secPath = sec.steps.map((step, idx) =>
      idx === sec.steps.length - 1 ? { ...step, siblings: sec.siblings } : step,
    );
    return {
      path: [...secPath, ...e.keySteps],
      rawKey: e.rawKey,
      normKey: e.normKey,
      start: e.start,
      end: e.end,
      value: e.value,
      valueKind: e.valueKind,
      quoted: e.quoted,
      unmappedSource: e.unmappedSource,
      objectId: sec.id,
    };
  });

  return {
    kind: 'ini',
    complete: true,
    leaves,
    scopes: sections.slice(1).map((s) => ({ id: s.id, start: s.start, end: s.end })),
    coveredRanges: [[0, text.length]],
  };
}

function findFirstUnquotedEquals(text: string, start: number, end: number): number {
  let quote: string | null = null;
  for (let i = start; i < end; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\' && quote === '"') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '=') {
      if (text[i + 1] === '=') return -1;
      return i;
    }
  }
  return -1;
}

export function parseStructuredDocuments(text: string, singleAssignment = false): ParsedDocument | null {
  const jsonDoc = parseJsonDocuments(text);
  if (jsonDoc && jsonDoc.complete) return jsonDoc;

  const iniDoc = parseIniTomlDocuments(text, singleAssignment);
  if (iniDoc) return iniDoc;

  if (jsonDoc && isJsonStreamPrefix(text, jsonDoc)) return jsonDoc;

  const yamlDoc = parseYamlDocuments(text);
  if (yamlDoc && jsonDoc) {
    return {
      kind: yamlDoc.kind,
      complete: yamlDoc.complete,
      leaves: [...jsonDoc.leaves, ...yamlDoc.leaves],
      scopes: [...jsonDoc.scopes, ...yamlDoc.scopes],
      coveredRanges: [...jsonDoc.coveredRanges, ...yamlDoc.coveredRanges],
    };
  }
  return yamlDoc ?? jsonDoc;
}

const GREP_PREFIX_RE = /^(?:\d+:(?:\d+:)?|(?:[A-Za-z]:)?(?:[^:\r\n]+:\d+:(?:\d+:)?|[^:\r\n]+?-\d+-))/;

export function parseGrepLineLeaves(text: string): ParsedLeaf[] {
  const leaves: ParsedLeaf[] = [];
  let lineStart = 0;
  for (const line of text.split('\n')) {
    const prefix = GREP_PREFIX_RE.exec(line);
    if (prefix) {
      const bodyStart = prefix[0].length;
      const offset = lineStart + bodyStart;
      const bodyEnd = line.endsWith('\r') ? line.length - 1 : line.length;
      for (const leaf of parseStructuredDocuments(line.slice(bodyStart, bodyEnd), true)?.leaves ?? []) {
        leaves.push({
          ...leaf,
          start: leaf.start + offset,
          end: leaf.end + offset,
          offsetMap: leaf.offsetMap?.map((pos) => pos + offset),
        });
      }
    }
    lineStart += line.length + 1;
  }
  return leaves;
}
