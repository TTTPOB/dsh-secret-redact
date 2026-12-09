import { getEncoding } from 'js-tiktoken';
import type { Tiktoken } from 'js-tiktoken';
import { HANDLE_PATTERN } from '../contracts.ts';
import type { StatisticalOptions } from '../contracts.ts';
import { normalizeKey } from './rules.ts';
import type { CompiledRules } from './rules.ts';

let cachedEncoder: Tiktoken | null = null;
const tokenLengthCache = new Map<string, number>();

export function getCl100kTokenCount(text: string): number {
  const cached = tokenLengthCache.get(text);
  if (cached !== undefined) return cached;
  if (!cachedEncoder) {
    cachedEncoder = getEncoding('cl100k_base');
  }
  const len = cachedEncoder.encode(text).length;
  if (tokenLengthCache.size >= 8192) {
    tokenLengthCache.clear();
  }
  tokenLengthCache.set(text, len);
  return len;
}

export interface StatHit {
  start: number;
  end: number;
  value: string;
  layer: 'statistical' | 'field';
  ruleId: string;
}

export interface Span {
  start: number;
  end: number;
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GIT_SHA1_RE = /^[0-9a-f]{40}$/i;
const SHA256_DIGEST_RE = /^@?sha256:[0-9a-f]{64}$/i;
const SHA512_INTEGRITY_RE = /^sha512-[A-Za-z0-9+/]+=*$/i;
/** A path leaf name that is a hex content address (md5/sha1/sha256/sha512 length). */
const HEX_OBJECT_NAME_RE = /^[0-9a-f]{24,}$/;

const PRINTABLE_ASCII_RE = /^[\x20-\x7e]+$/;
const HANDLE_EXACT_RE = new RegExp(`^${HANDLE_PATTERN.source}$`);
const HANDLE_PREFIX = '[::redaction__';
const PARAMETER_EXPANSION_RE =
  /\$\{[A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])?(?::[-=]([^}\r\n]*))?\}/gd;
const NON_WS_TOKEN_RE = /\S+/g;
const scanRegexCache = new WeakMap<RegExp, RegExp>();
const exactRegexCache = new WeakMap<RegExp, RegExp>();

function getScanRegex(base: RegExp): RegExp {
  if (base.global && base.hasIndices) return base;
  let cached = scanRegexCache.get(base);
  if (!cached) {
    const rawFlags = base.flags;
    const withG = rawFlags.includes('g') ? rawFlags : rawFlags + 'g';
    const withD = withG.includes('d') ? withG : withG + 'd';
    cached = new RegExp(base.source, withD);
    scanRegexCache.set(base, cached);
  }
  return cached;
}

function getExactRegex(fmt: { regex: RegExp; exactRegex?: RegExp }): RegExp {
  if (fmt.exactRegex) return fmt.exactRegex;
  let cached = exactRegexCache.get(fmt.regex);
  if (!cached) {
    cached = new RegExp(`^(?:${fmt.regex.source})$`, fmt.regex.flags.replace(/[gd]/g, ''));
    exactRegexCache.set(fmt.regex, cached);
  }
  return cached;
}
export const PLACEHOLDER_RE =
  /^(?:<[A-Z][A-Z0-9_]*>|\$\{[A-Za-z_][A-Za-z0-9_]*\}|\{\{\s*[A-Za-z0-9_.-]+\s*\}\})$/;
const PLACEHOLDER_SPAN_RE =
  /(?:<[A-Z][A-Z0-9_]*>|\$\{[A-Za-z_][A-Za-z0-9_]*\}|\{\{\s*[A-Za-z0-9_.-]+\s*\}\})/g;
const PLACEHOLDER_BEFORE_RE = /[\s=:"'(\[{,;/]/;
const PLACEHOLDER_AFTER_RE = /[\s"')\]},;&#/]/;

const MEDIA_DATA_URI_RE =
  /data:(?:image|audio|video|font|application\/octet-stream)\/[a-zA-Z0-9.+_-]+(?:;[a-zA-Z0-9.=_-]+)*;base64,[A-Za-z0-9+/=\r\n]+/gi;
const DIGEST_SKIP_RE = /(?:@?sha256:[0-9a-fA-F]{64}|sha512-[A-Za-z0-9+/]+={0,2})/g;

const SEMVER_RE = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const NAME_SEMVER_RE = /^[A-Za-z][A-Za-z0-9._-]*-v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const PKG_SEMVER_RE =
  /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+@v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/i;
const IMAGE_TAG_RE =
  /^[a-z0-9._-]+(?:\/[a-z0-9._-]+)+:(?:v?\d[\d.a-zA-Z_-]*|latest|alpine|slim|dev|prod|rc\d*)$/;
const ISO_DATE_RE =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const TIME_RE = /^\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5}|\/\d{1,2})?$/;
const IPV6_RE =
  /^(?:\[?(?:[0-9a-fA-F]{0,4}:){3,7}[0-9a-fA-F]{0,4}(?:\](?::\d{1,5})?|\/\d{1,3})?)$/;
const MAC_RE = /^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/;
const HOST_PORT_RE = /^[A-Za-z0-9][A-Za-z0-9.-]*:\d{1,5}$/;
const HOST_IP_PORT_RE =
  /^[A-Za-z0-9._-]+\/\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$/;
const SERVICE_USER_HOST_PORT_RE =
  /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+:\d{1,5}$/;
const FQDN_RE =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|edu|gov|io|dev|app|nl|de|uk|fr|cn|jp|ru|au|ca|br|it|es|pl|cz|se|no|fi|ch|at|be|dk|tw|hk|sg|kr|in|local|internal|lan)$/i;
const SYSLOG_TAG_RE =
  /^[a-zA-Z_][a-zA-Z0-9_.-]*(?:\[\d+\]|\([a-zA-Z0-9_:.,-]+\))$/;

const FILE_EXT_RE =
  /\.(?:ts|tsx|js|jsx|mjs|cjs|json|ya?ml|toml|ini|conf|cfg|md|txt|log|css|scss|less|html|xml|svg|png|jpe?g|gif|webp|ico|woff2?|ttf|eot|so(?:\.\d+)*|dylib|dll|exe|py|go|rs|java|kt|c|cc|cpp|h|hpp|sh|bash|zsh|fish|ps1|lock|map|gz|bz2|xz|zip|tar|tgz|whl|deb|rpm|jar|pdf|db|sqlite)$/i;

export function collectSkipSpans(
  text: string,
  notSecretFormats: { id: string; regex: RegExp; exactRegex?: RegExp }[],
): Span[] {
  const spans: Span[] = [];

  MEDIA_DATA_URI_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = MEDIA_DATA_URI_RE.exec(text)) !== null) {
    spans.push({ start: m.index, end: m.index + m[0].length });
  }

  DIGEST_SKIP_RE.lastIndex = 0;
  while ((m = DIGEST_SKIP_RE.exec(text)) !== null) {
    spans.push({ start: m.index, end: m.index + m[0].length });
  }

  for (const fmt of notSecretFormats) {
    const re = getScanRegex(fmt.regex);
    re.lastIndex = 0;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      let s = m.index;
      let e = m.index + m[0].length;
      if (m.length > 1 && m.indices?.[1]) {
        s = m.indices[1][0];
        e = m.indices[1][1];
        if (e < m.index + m[0].length && e > m.index) {
          re.lastIndex = e;
        }
      }
      spans.push({ start: s, end: e });
    }
  }

  return spans;
}

/**
 * Contexts where substring propagation must not substitute a known value. Detection
 * already exempts digests (`sha256:`, `@sha256:`, npm integrity) and whole file paths;
 * propagation matches substrings, so it needs the same exemptions plus the leaf name of
 * a content-addressed object path (`<dir>/<2 hex>/<64 hex>`), where a long hex names an
 * immutable object rather than a credential.
 */
export function collectDigestContextSpans(
  text: string,
  compiledRules: CompiledRules,
): Span[] {
  const spans = collectSkipSpans(text, compiledRules.notSecretFormats);
  NON_WS_TOKEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = NON_WS_TOKEN_RE.exec(text)) !== null) {
    const token = m[0];
    let s = 0;
    let e = token.length;
    while (s < e && ["'", '(', '`', '"'].includes(token[s]!)) s++;
    while (e > s && [")", "]", ">", ",", ";", "'", '"', '`'].includes(token[e - 1]!)) e--;
    const tokenText = token.slice(s, e);
    if (!isFilePathLike(tokenText)) continue;
    const slash = tokenText.lastIndexOf('/');
    const leaf = tokenText.slice(slash + 1);
    if (HEX_OBJECT_NAME_RE.test(leaf)) {
      const start = m.index + s + slash + 1;
      spans.push({ start, end: start + leaf.length });
    }
  }
  return spans;
}

export function mergeSortedSpans(spans: readonly Span[]): Span[] {
  if (spans.length <= 1) return spans.slice();
  const sorted = spans.slice().sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: Span[] = [{ start: sorted[0]!.start, end: sorted[0]!.end }];
  for (let i = 1; i < sorted.length; i++) {
    const cur = sorted[i]!;
    const prev = merged[merged.length - 1]!;
    if (cur.start <= prev.end) {
      if (cur.end > prev.end) prev.end = cur.end;
    } else {
      merged.push({ start: cur.start, end: cur.end });
    }
  }
  return merged;
}

export function overlapsAnySpan(start: number, end: number, spans: Span[]): boolean {
  for (const s of spans) {
    if (start < s.end && end > s.start) return true;
  }
  return false;
}

function overlapsMergedSpan(start: number, end: number, merged: Span[]): boolean {
  let lo = 0;
  let hi = merged.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const s = merged[mid]!;
    if (end <= s.start) {
      hi = mid - 1;
    } else if (start >= s.end) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

export function isCoveredByAnySpan(start: number, end: number, spans: Span[]): boolean {
  for (const s of spans) {
    if (s.start <= start && s.end >= end) return true;
  }
  return false;
}

export function collectPlaceholderSpans(text: string): Span[] {
  const spans: Span[] = [];
  PLACEHOLDER_SPAN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PLACEHOLDER_SPAN_RE.exec(text)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    const okBefore = start === 0 || PLACEHOLDER_BEFORE_RE.test(text[start - 1]);
    const okAfter = end === text.length || PLACEHOLDER_AFTER_RE.test(text[end]);
    if (okBefore && okAfter) {
      spans.push({ start, end });
    }
  }
  return spans;
}

export interface ParameterExpansion extends Span {
  fallback?: Span;
}

// Match simple shell references and defaults without interpreting the shell.
export function scanParameterExpansions(text: string): ParameterExpansion[] {
  if (!text.includes('${')) return [];
  const expansions: ParameterExpansion[] = [];
  const re = /\$\{[A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])?(?::[-=]([^{}\r\n]*))?\}/gd;
  for (const m of text.matchAll(re)) {
    const fallback = m.indices?.[1];
    expansions.push({
      start: m.index,
      end: m.index + m[0].length,
      fallback: fallback ? { start: fallback[0], end: fallback[1] } : undefined,
    });
  }
  return expansions;
}

function hasAtLeastNDistinctChars(s: string, minDistinct: number): boolean {
  const seen = new Set<number>();
  for (let i = 0; i < s.length; i++) {
    seen.add(s.charCodeAt(i));
    if (seen.size >= minDistinct) return true;
  }
  return false;
}

function isFilePathLike(s: string): boolean {
  if (s.startsWith('./') || s.startsWith('../') || s.startsWith('~/')) {
    return true;
  }
  if (/^[A-Za-z]:[/\\]/.test(s)) {
    return true;
  }
  if (FILE_EXT_RE.test(s) && /^[A-Za-z0-9._@/+-]+$/.test(s)) {
    return true;
  }
  if (s.includes('+') || s.endsWith('=')) {
    // Base64 payloads frequently use '+' and trailing '='.
    return false;
  }
  if (s.startsWith('/')) {
    const parts = s.split('/').filter(Boolean);
    if (parts.length >= 2) return true;
    if (parts.length === 1 && FILE_EXT_RE.test(parts[0])) return true;
    return false;
  }
  if (s.includes('/')) {
    const parts = s.split('/').filter(Boolean);
    if (parts.length >= 2 && FILE_EXT_RE.test(parts[parts.length - 1])) {
      return true;
    }
    if (parts.length >= 3 && parts.every((p) => /^[A-Za-z0-9._@-]+$/.test(p))) {
      return true;
    }
  }
  if (FILE_EXT_RE.test(s) && /^[A-Za-z0-9._@+-]+$/.test(s)) {
    return true;
  }
  return false;
}

// Require a version or a slash-delimited name, and lexical words in every segment.
function isVersionedIdentifier(s: string): boolean {
  if (!/^[a-z][a-z0-9./-]*$/.test(s) || !/[/-].*[0-9]|\//.test(s)) return false;
  const isWord = (word: string) => /^[a-z]{2,}$/.test(word) && (
    KNOWN_DEV_CHUNKS.has(word) ||
    Math.min(getCl100kTokenCount(word), getCl100kTokenCount(' ' + word)) <= Math.max(1, word.length / 2.5)
  );
  let words = 0;
  for (const section of s.split('/')) {
    let sectionWords = 0;
    for (const part of section.split(/[-.]/)) {
      if (/^(?:v\d{1,3}|\d{1,2})$/.test(part)) continue;
      const word = part.replace(/\d{1,2}$/, '');
      if (!isWord(word)) return false;
      sectionWords++;
    }
    if (sectionWords === 0) return false;
    words += sectionWords;
  }
  return words >= 2;
}

const KNOWN_DEV_CHUNKS = new Set([
  'k8s', 's3', 'b2', 'v1', 'v2', 'v3', 'x86', '64', '32', 'utf8', 'sha1',
  'sha256', 'sha512', 'md5', 'oauth2', 'http2', 'tls1', 'ipv4', 'ipv6',
  'i18n', 'l10n', 'ec2', 'rds', 'sqs', 'sns', 'iam', 'cdn', 'jvm', 'gpt',
]);



function isDecomposableIdentifier(s: string): boolean {
  if (!/^[A-Za-z0-9_.-]+$/.test(s)) return false;

  // Split on delimiters first, then camelCase/acronym boundaries.
  const rough = s.split(/[_.-]+/).filter(Boolean);
  const parts: string[] = [];
  for (const r of rough) {
    const sub = r
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
      .split(' ')
      .filter(Boolean);
    parts.push(...sub);
  }

  if (parts.length < 2) return false;

  let goodParts = 0;
  let wordParts = 0;
  let coveredChars = 0;
  for (const p of parts) {
    if (KNOWN_DEV_CHUNKS.has(p.toLowerCase())) {
      goodParts++;
      wordParts++;
      coveredChars += p.length;
      continue;
    }
    if (/^[A-Za-z]{2,}$/.test(p)) {
      const tokCount = Math.min(
        getCl100kTokenCount(p),
        getCl100kTokenCount(' ' + p),
      );
      // Real English words or common dev abbreviations encode in 1 token (or 2 for long words).
      if (tokCount === 1 || p.length / tokCount >= 3.0) {
        goodParts++;
        if (p.length >= 3) wordParts++;
        coveredChars += p.length;
      }
      continue;
    }
    if (/^(?:\d{1,16}|[a-z])$/.test(p)) {
      goodParts++;
      coveredChars += p.length;
    }
  }

  return goodParts === parts.length && wordParts >= 1 && coveredChars >= s.length * 0.65;
}

const SHORT_DIGITS_RE = /^\d{1,4}$/;

/**
 * Compute the fraction of alphanumeric characters belonging to word-like segments
 * (short <=4-digit numbers or segments whose cl100k token efficiency reaches maxCharsPerToken).
 * Punctuation is excluded so a single unfamiliar abbreviation or separator does not pull down
 * the whole identifier. Returns null when the candidate contains no alphanumeric characters.
 */
export interface WordyRunStats {
  wordyShare: number;
  maxNonWordyRunLength: number;
}

/**
 * Summarize alphanumeric segment wordiness across a candidate, ignoring punctuation.
 * A segment is wordy if it is a <=4-digit number or its cl100k token efficiency reaches
 * maxCharsPerToken. Returns null when the candidate contains no alphanumeric characters.
 */
const ALNUM_RUN_RE = /[A-Za-z0-9]+/g;

/**
 * Summarize alphanumeric segment wordiness across a candidate, ignoring punctuation.
 * A segment is wordy if it is a <=4-digit number or its cl100k token efficiency reaches
 * maxCharsPerToken. Adjacent non-wordy segments separated only by a single `-` or `_` are
 * merged (including the separator) when computing maxNonWordyRunLength so base64url tokens
 * are not fragmented, while `.`, `:`, `/`, `@`, `#` stay split.
 * Returns null when the candidate contains no alphanumeric characters.
 */
export function analyzeWordyRuns(candidate: string, maxCharsPerToken: number): WordyRunStats | null {
  let totalAlnumChars = 0;
  let wordyAlnumChars = 0;
  let maxNonWordyRunLength = 0;
  let mergedStart = -1;
  let mergedEnd = -1;

  ALNUM_RUN_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ALNUM_RUN_RE.exec(candidate)) !== null) {
    const run = match[0];
    const start = match.index;
    const end = start + run.length;
    totalAlnumChars += run.length;

    const isWordy =
      SHORT_DIGITS_RE.test(run) ||
      run.length / Math.min(getCl100kTokenCount(run), getCl100kTokenCount(' ' + run)) >=
        maxCharsPerToken;

    if (isWordy) {
      wordyAlnumChars += run.length;
      mergedStart = -1;
      mergedEnd = -1;
      continue;
    }

    const canMerge =
      mergedEnd !== -1 &&
      start - mergedEnd === 1 &&
      (candidate[mergedEnd] === '-' || candidate[mergedEnd] === '_');
    if (canMerge) {
      mergedEnd = end;
    } else {
      mergedStart = start;
      mergedEnd = end;
    }
    const mergedLen = mergedEnd - mergedStart;
    if (mergedLen > maxNonWordyRunLength) {
      maxNonWordyRunLength = mergedLen;
    }
  }

  if (totalAlnumChars === 0) return null;
  return {
    wordyShare: wordyAlnumChars / totalAlnumChars,
    maxNonWordyRunLength,
  };
}

export function computeWordyShare(candidate: string, maxCharsPerToken: number): number | null {
  return analyzeWordyRuns(candidate, maxCharsPerToken)?.wordyShare ?? null;
}

/** True when a rule file exempts this exact string as a known identifier shape. */
export function matchesNotSecretShape(
  value: string,
  notSecretFormats: { id: string; regex: RegExp; exactRegex?: RegExp }[],
): boolean {
  for (const fmt of notSecretFormats) {
    if (getExactRegex(fmt).test(value)) return true;
  }
  return false;
}

/**
 * Evaluate a single candidate string under statistical rules.
 * Returns null if skipped, or `{ ruleId }` if it should be masked.
 */
export function evaluateStatisticalCandidate(
  candidate: string,
  options: {
    isAssignmentRhs: boolean;
    statsOpts: StatisticalOptions;
    notSecretFormats: { id: string; regex: RegExp; exactRegex?: RegExp }[];
    /** True when the candidate was cut out of a longer token by splitStructuralRuns. */
    isFragment?: boolean;
  },
): { ruleId: string } | null {
  if (candidate.length === 0 || candidate.length < options.statsOpts.minLength) return null;
  if (!PRINTABLE_ASCII_RE.test(candidate)) return null;
  if (candidate.startsWith(HANDLE_PREFIX) && HANDLE_EXACT_RE.test(candidate)) return null;
  if (
    (candidate[0] === '<' || candidate[0] === '$' || candidate[0] === '{') &&
    PLACEHOLDER_RE.test(candidate)
  ) {
    return null;
  }

  if (UUID_RE.test(candidate)) return null;

  // A statistical candidate is one compact value; whitespace means the span covers
  // several words (a model name, a log phrase), not one opaque secret.
  if (/\s/.test(candidate)) return null;
  if (
    GIT_SHA1_RE.test(candidate) ||
    SHA256_DIGEST_RE.test(candidate) ||
    SHA512_INTEGRITY_RE.test(candidate)
  ) {
    return null;
  }

  // Rule-file identifier exemptions describe complete tokens. A run cut out of a longer
  // token must not inherit them: `call_<hex>:ptc:bad` is malformed as a whole, yet its
  // first run alone looks like a well-formed tool-call id.
  if (!options.isFragment && matchesNotSecretShape(candidate, options.notSecretFormats)) return null;

  if (!hasAtLeastNDistinctChars(candidate, 3)) return null;
  if (isVersionedIdentifier(candidate)) return null;

  if (
    SEMVER_RE.test(candidate) ||
    NAME_SEMVER_RE.test(candidate) ||
    PKG_SEMVER_RE.test(candidate) ||
    IMAGE_TAG_RE.test(candidate) ||
    ISO_DATE_RE.test(candidate) ||
    TIME_RE.test(candidate) ||
    IPV4_RE.test(candidate) ||
    IPV6_RE.test(candidate) ||
    MAC_RE.test(candidate) ||
    FQDN_RE.test(candidate)
  ) {
    return null;
  }

  if (!options.isAssignmentRhs) {
    if (
      HOST_PORT_RE.test(candidate) ||
      HOST_IP_PORT_RE.test(candidate) ||
      SERVICE_USER_HOST_PORT_RE.test(candidate) ||
      SYSLOG_TAG_RE.test(candidate)
    ) {
      return null;
    }
    if (isFilePathLike(candidate)) return null;
    if (isDecomposableIdentifier(candidate)) return null;
  }

  const runStats = analyzeWordyRuns(candidate, options.statsOpts.maxCharsPerToken);
  if (
    runStats !== null &&
    (runStats.wordyShare <= options.statsOpts.maxWordyShare ||
      runStats.maxNonWordyRunLength >= options.statsOpts.minLength)
  ) {
    return { ruleId: 'statistical:bpe-te' };
  }

  return null;
}

const URL_RE =
  /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:[^\s"'<>`|)\]]*\[[0-9a-fA-F:.%]+\][^\s"'<>`|)\]]*|[^\s"'<>`|)\]]+)/g;

function trimUrlTrailingPunct(text: string, start: number, end: number): number {
  let e = end;
  while (e > start) {
    const ch = text[e - 1];
    if (ch === '.' || ch === ',' || ch === ';' || ch === ':') {
      e--;
    } else {
      break;
    }
  }
  return e;
}

const BARE_REQUEST_LINE_RE =
  /^\s*(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE) (\/[^\s#]*) HTTP\/\d(?:\.\d)?\s*$/d;

/**
 * Inspect URL credentials and path/query candidates, also accepting origin-form
 * targets inside quoted HTTP access-log request lines.
 */
export function scanUrls(
  text: string,
  compiledRules: CompiledRules,
  statsOpts: StatisticalOptions,
  skipSpans: Span[],
): { hits: StatHit[]; urlRanges: Span[] } {
  const hits: StatHit[] = [];
  const urlRanges: Span[] = [];
  // Access logs quote the request line; do not interpret standalone file paths
  // or arbitrary text as HTTP request targets.
  const requestLine = /"[A-Z][A-Z-]{0,31} (\/[^"#\s]*) HTTP\/\d(?:\.\d)?"/gd;
  for (const match of text.matchAll(requestLine)) {
    const target = match.indices?.[1];
    if (!target) continue;
    const [start, end] = target;
    if (isCoveredByAnySpan(start, end, skipSpans)) continue;
    urlRanges.push({ start, end });
    scanUrlPathAndQuery(text, start, end, compiledRules, statsOpts, hits);
  }
  // A string that is exactly one request line, such as a decoded JSON log `request` field.
  const bare = BARE_REQUEST_LINE_RE.exec(text)?.indices?.[1];
  if (bare && !isCoveredByAnySpan(bare[0], bare[1], skipSpans) &&
    !urlRanges.some((r) => r.start === bare[0] && r.end === bare[1])) {
    urlRanges.push({ start: bare[0], end: bare[1] });
    scanUrlPathAndQuery(text, bare[0], bare[1], compiledRules, statsOpts, hits);
  }

  const re = new RegExp(URL_RE.source, 'g');
  let m: RegExpExecArray | null;

  while ((m = re.exec(text)) !== null) {
    const urlStart = m.index;
    const urlEnd = trimUrlTrailingPunct(text, urlStart, urlStart + m[0].length);
    if (urlEnd <= urlStart) continue;
    if (isCoveredByAnySpan(urlStart, urlEnd, skipSpans)) continue;

    urlRanges.push({ start: urlStart, end: urlEnd });

    const schemeSep = text.indexOf('://', urlStart);
    if (schemeSep === -1 || schemeSep + 3 >= urlEnd) continue;
    const authStart = schemeSep + 3;

    // Locate end of authority ('/', '?', '#', or urlEnd).
    let authEnd = urlEnd;
    for (let i = authStart; i < urlEnd; i++) {
      const c = text[i];
      if (c === '/' || c === '?' || c === '#') {
        authEnd = i;
        break;
      }
    }

    // 1. Userinfo in authority.
    const atIdx = text.indexOf('@', authStart);
    if (atIdx !== -1 && atIdx < authEnd) {
      const colonIdx = text.indexOf(':', authStart);
      if (colonIdx !== -1 && colonIdx < atIdx) {
        const pwStart = colonIdx + 1;
        const pwEnd = atIdx;
        if (pwEnd > pwStart) {
          const pw = text.slice(pwStart, pwEnd);
          if (!HANDLE_EXACT_RE.test(pw) && !PLACEHOLDER_RE.test(pw)) {
            hits.push({
              start: pwStart,
              end: pwEnd,
              value: pw,
              layer: 'field',
              ruleId: 'generic:url-userinfo-password',
            });
          }
        }
      } else {
        const userOnly = text.slice(authStart, atIdx);
        const evalRes = evaluateStatisticalCandidate(userOnly, {
          isAssignmentRhs: false,
          statsOpts,
          notSecretFormats: compiledRules.notSecretFormats,
        });
        if (evalRes) {
          hits.push({
            start: authStart,
            end: atIdx,
            value: userOnly,
            layer: 'statistical',
            ruleId: evalRes.ruleId,
          });
        }
      }
    }

    scanUrlPathAndQuery(text, authEnd, urlEnd, compiledRules, statsOpts, hits, authStart);
  }

  return { hits, urlRanges };
}

function scanUrlPathAndQuery(
  text: string,
  pathStart: number,
  end: number,
  compiledRules: CompiledRules,
  statsOpts: StatisticalOptions,
  hits: StatHit[],
  authStart?: number,
): void {
  // Determine query and fragment bounds.
  let qIdx = text.indexOf('?', pathStart);
  if (qIdx >= end) qIdx = -1;
  let fragIdx = text.indexOf('#', pathStart);
  if (fragIdx >= end) fragIdx = -1;
  if (fragIdx !== -1 && qIdx > fragIdx) qIdx = -1;

  const pathEnd =
    qIdx !== -1 ? qIdx : fragIdx !== -1 ? fragIdx : end;

  // 2. Path segments.
  if (pathStart < pathEnd) {
    let segStart = pathStart + 1;
    while (segStart < pathEnd) {
      let segEnd = text.indexOf('/', segStart);
      if (segEnd === -1 || segEnd > pathEnd) segEnd = pathEnd;
      if (segEnd > segStart) {
        const seg = text.slice(segStart, segEnd);
        const prefix = authStart === undefined ? '' : text.slice(authStart, segStart);
        const githubRef = /^github\.com\/[\w.-]+\/[\w.-]+\/(?:blob|tree|commit)\/$/i.test(prefix) &&
          /^[0-9a-f]{7,40}$/i.test(seg);
        const dot = seg.indexOf('.');
        const uuid = dot === -1 ? seg : seg.slice(0, dot);
        if (UUID_RE.test(uuid)) {
          hits.push({
            start: segStart,
            end: segStart + uuid.length,
            value: uuid,
            layer: 'statistical',
            ruleId: 'statistical:uuid',
          });
        } else if (!githubRef && !FILE_EXT_RE.test(seg)) {
          const evalRes = evaluateStatisticalCandidate(seg, {
            isAssignmentRhs: false,
            statsOpts,
            notSecretFormats: compiledRules.notSecretFormats,
          });
          if (evalRes) {
            hits.push({
              start: segStart,
              end: segEnd,
              value: seg,
              layer: 'statistical',
              ruleId: evalRes.ruleId,
            });
          }
        }
      }
      segStart = segEnd + 1;
    }
  }

  // 3. Query params.
  if (qIdx !== -1) {
    const qEnd = fragIdx !== -1 && fragIdx > qIdx ? fragIdx : end;
    let pStart = qIdx + 1;
    while (pStart < qEnd) {
      let pEnd = text.indexOf('&', pStart);
      if (pEnd === -1 || pEnd > qEnd) pEnd = qEnd;
      const eqIdx = text.indexOf('=', pStart);
      if (eqIdx !== -1 && eqIdx < pEnd) {
        const rawParamKey = text.slice(pStart, eqIdx);
        const normParamKey = normalizeKey(rawParamKey);
        const vStart = eqIdx + 1;
        const vEnd = pEnd;
        if (vEnd > vStart) {
          const val = text.slice(vStart, vEnd);
          if (!HANDLE_EXACT_RE.test(val) && !PLACEHOLDER_RE.test(val)) {
            if (
              compiledRules.queryParams.has(normParamKey) &&
              !compiledRules.notSecretKeys.has(normParamKey)
            ) {
              hits.push({
                start: vStart,
                end: vEnd,
                value: val,
                layer: 'field',
                ruleId: `generic:query-param:${normParamKey}`,
              });
            } else {
              const evalRes = evaluateStatisticalCandidate(val, {
                isAssignmentRhs: true,
                statsOpts,
                notSecretFormats: compiledRules.notSecretFormats,
              });
              if (evalRes) {
                hits.push({
                  start: vStart,
                  end: vEnd,
                  value: val,
                  layer: 'statistical',
                  ruleId: evalRes.ruleId,
                });
              }
            }
          }
        }
      }
      pStart = pEnd + 1;
    }
  }
}

function isQuote(ch: string | undefined): boolean {
  return ch === '"' || ch === "'" || ch === '`';
}

function stripOuterWrapperDelimiters(
  text: string,
  start: number,
  end: number,
): { start: number; end: number; quoted: boolean } {
  let s = start;
  let e = end;
  let quoted = false;

  // Strip trailing sentence punctuation first (including trailing ':', avoiding '::').
  while (e > s) {
    const ch = text[e - 1];
    if (ch === ',' || ch === ';' || ch === '.' || (ch === ':' && text[e - 2] !== ':')) {
      e--;
    } else {
      break;
    }
  }

  let changed = true;
  while (changed && e > s) {
    if (PLACEHOLDER_RE.test(text.slice(s, e))) break;
    changed = false;
    const first = text[s];
    const last = text[e - 1];
    if (
      (first === '(' && last === ')') ||
      (first === '[' && last === ']') ||
      (first === '{' && last === '}') ||
      (first === '<' && last === '>')
    ) {
      s++;
      e--;
      changed = true;
      continue;
    }
    if (
      e - s >= 2 &&
      ((first === '"' && last === '"') ||
        (first === "'" && last === "'") ||
        (first === '`' && last === '`'))
    ) {
      s++;
      e--;
      quoted = true;
      changed = true;
      continue;
    }
    // Escaped quote wrapper: `token=\"secret\"` in shell or log text. The quotes and the
    // backslashes that escape them are syntax around the value, never part of the interval.
    if (
      e - s >= 4 &&
      first === '\\' &&
      isQuote(text[s + 1]) &&
      text[s + 1] === last &&
      text[e - 2] === '\\'
    ) {
      s += 2;
      e -= 2;
      quoted = true;
      changed = true;
      continue;
    }
    // Unpaired escaped quote opener in a broken fragment (`\"secret`), only when no inner closing quote exists.
    if (
      e - s >= 3 &&
      first === '\\' &&
      isQuote(text[s + 1]) &&
      !text.slice(s + 2, e - 1).includes(text[s + 1]!)
    ) {
      s += 2;
      quoted = true;
      changed = true;
      continue;
    }
    // Unpaired leading/trailing bracket or quote in broken JSON/YAML fragments.
    // Do not strip an opener/closer if its mate appears inside the token (e.g. `sshd[123]` or `"prefix"secret`).
    if (
      first === '(' ||
      first === '[' ||
      first === '{' ||
      first === '<' ||
      ((first === '"' || first === "'") && !text.slice(s + 1, e - 1).includes(first))
    ) {
      s++;
      changed = true;
      continue;
    }
    const inner = text.slice(s, e - 1);
    if (
      (last === ')' && !inner.includes('(')) ||
      (last === ']' && !inner.includes('[')) ||
      (last === '}' && !inner.includes('{')) ||
      (last === '>' && !inner.includes('<')) ||
      last === '"' ||
      last === "'"
    ) {
      e--;
      // The closer was escaped (`…\"`): its backslash is quoting too, so the interval must
      // not end with a dangling escape.
      if (e > s && text[e - 1] === '\\') e--;
      changed = true;
      continue;
    }
  }

  return { start: s, end: e, quoted };
}

// Separators used to split a confirmed structural fragment into opaque runs.
const ASSIGN_LHS_RE = /^(?:--?[A-Za-z0-9_-]+|[A-Za-z_][A-Za-z0-9_.\-\[\]]*)$/;
const FRAGMENT_DELIMITER_RE = /["'`,;()<>[\]{}\\:#|]/;
const PAIRED_QUOTES_RE = /"[^"]*"|'[^']*'|`[^`]*`/;
const KEY_VALUE_SYNTAX_RE =
  /(?:["']\s*[:,]|[:,]\s*["'{\[]|[,;|{\[(]\s*[A-Za-z_][A-Za-z0-9_.-]*\s*=|\{[^}]*:[^}]*\})/;
const CODE_STRUCTURE_RE =
  /(?:[)\]]\??\.[A-Za-z_]|[A-Za-z_]\.[A-Za-z0-9_]+(?:<[^>]+>|\[[^\]]+\])|\]\(|[({\[<][^)}\]>]*[)}\]>].*[({\[<][^)}\]>]*[)}\]>])/;

/**
 * Score the opaque runs of a value the same way for every caller: only values with
 * paired quotes, key-value syntax, or (outside parsed JSON strings) code/bracket structure
 * are cut before scoring. A lone `#`, `:`, `,`, bracket, or backslash stays intact.
 */
export function collectStatisticalRunHits(
  text: string,
  baseOffset: number,
  value: string,
  compiledRules: CompiledRules,
  statsOpts: StatisticalOptions,
  isAssignmentRhs: boolean,
  skipSpans: Span[] = [],
  parsedJsonLeaf = false,
): StatHit[] {
  // Whole-token shapes that legitimately contain delimiters keep their existing exemption:
  // splitting them would score a timestamp or address fragment as a random string, and
  // cutting a rule-file exempted identifier would let one run look like a valid id alone.
  if (
    ISO_DATE_RE.test(value) ||
    TIME_RE.test(value) ||
    IPV4_RE.test(value) ||
    IPV6_RE.test(value) ||
    MAC_RE.test(value) ||
    matchesNotSecretShape(value, compiledRules.notSecretFormats)
  ) {
    return [];
  }
  const shouldSplit = parsedJsonLeaf
    ? PAIRED_QUOTES_RE.test(value) || KEY_VALUE_SYNTAX_RE.test(value)
    : isStructuralFragment(value);
  const runs = shouldSplit ? splitStructuralRuns(value) : [{ start: 0, end: value.length }];
  const isFragment = runs.length > 1;
  const hits: StatHit[] = [];
  for (const run of runs) {
    let runStart = run.start;
    let runEnd = run.end;
    let runIsAssignmentRhs = isAssignmentRhs;
    if (shouldSplit) {
      const rawRun = value.slice(runStart, runEnd);
      const eqIdx = rawRun.indexOf('=');
      if (eqIdx > 0 && eqIdx < rawRun.length - 1 && rawRun[eqIdx + 1] !== '=') {
        if (ASSIGN_LHS_RE.test(rawRun.slice(0, eqIdx))) {
          runStart += eqIdx + 1;
          runIsAssignmentRhs = true;
        }
      }
    }
    const start = baseOffset + runStart;
    const end = baseOffset + runEnd;
    if (overlapsAnySpan(start, end, skipSpans)) continue;
    const piece = value.slice(runStart, runEnd);
    const evalRes = evaluateStatisticalCandidate(piece, {
      isAssignmentRhs: runIsAssignmentRhs,
      statsOpts,
      notSecretFormats: compiledRules.notSecretFormats,
      isFragment,
    });
    if (evalRes) {
      hits.push({ start, end, value: piece, layer: 'statistical', ruleId: evalRes.ruleId });
    }
  }
  return hits;
}

/** True when the text shows paired quotes, key-value syntax, or structured code delimiters. */
export function isStructuralFragment(value: string): boolean {
  return (
    PAIRED_QUOTES_RE.test(value) ||
    KEY_VALUE_SYNTAX_RE.test(value) ||
    CODE_STRUCTURE_RE.test(value)
  );
}

/** Split a compact token into the opaque runs between structural delimiters. */
export function splitStructuralRuns(token: string): Span[] {
  const runs: Span[] = [];
  let start = 0;
  for (let i = 0; i < token.length; i++) {
    if (FRAGMENT_DELIMITER_RE.test(token[i])) {
      if (i > start) runs.push({ start, end: i });
      start = i + 1;
    }
  }
  if (start < token.length) runs.push({ start, end: token.length });
  return runs;
}

/**
 * Extract candidates from unstructured text (logs, broken JSON/YAML fragments, CLI snippets).
 * Handles quotes, first-`=` assignments, whitespace, and outer wrappers.
 */
export function scanUnstructuredCandidates(
  text: string,
  compiledRules: CompiledRules,
  statsOpts: StatisticalOptions,
  skipSpans: Span[],
): StatHit[] {
  const hits: StatHit[] = [];
  const len = text.length;
  let i = 0;

  while (i < len) {
    // Skip whitespace and non-ASCII characters outside quotes.
    const code = text.charCodeAt(i);
    if (code <= 0x20 || code > 0x7e) {
      i++;
      continue;
    }

    // Quoted literal (single line, no spaces or inside assignment/JSON fragment).
    if (text[i] === '"' || text[i] === "'" || text[i] === '`') {
      const quote = text[i];
      const qStart = i + 1;
      let j = qStart;
      let hasNewline = false;
      while (j < len) {
        if (quote !== "'" && text[j] === '\\' && j + 1 < len) {
          j += 2;
          continue;
        }
        if (text[j] === '\n' || text[j] === '\r') {
          hasNewline = true;
          break;
        }
        if (text[j] === quote) break;
        j++;
      }
      if (!hasNewline && j < len && text[j] === quote) {
        const qEnd = j;
        i = j + 1;
        if (qEnd > qStart && !overlapsAnySpan(qStart, qEnd, skipSpans)) {
          const val = text.slice(qStart, qEnd);
          if (!val.includes(' ') && !val.includes('\t')) {
            const eqIdx = val.indexOf('=');
            if (eqIdx > 0 && eqIdx < val.length - 1 && val[eqIdx + 1] !== '=' && ASSIGN_LHS_RE.test(val.slice(0, eqIdx))) {
              const rhsStart = qStart + eqIdx + 1;
              const rhs = val.slice(eqIdx + 1);
              hits.push(
                ...collectStatisticalRunHits(text, rhsStart, rhs, compiledRules, statsOpts, true, skipSpans),
              );
            } else {
              hits.push(
                ...collectStatisticalRunHits(text, qStart, val, compiledRules, statsOpts, false, skipSpans),
              );
            }
          }
        }
        continue;
      }
    }

    // Compact whitespace-delimited ASCII token (stop a leading URL before a shell pipe `|`).
    const tokStart = i;
    while (i < len) {
      const c = text.charCodeAt(i);
      if (c <= 0x20 || c > 0x7e) break;
      if (c === 0x7c && /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(text.slice(tokStart, i))) break;
      i++;
    }
    const tokEnd = i;
    if (overlapsMergedSpan(tokStart, tokEnd, skipSpans)) continue;

    const stripped = stripOuterWrapperDelimiters(text, tokStart, tokEnd);
    if (stripped.end <= stripped.start) continue;
    if (overlapsMergedSpan(stripped.start, stripped.end, skipSpans)) continue;

    const rawTok = text.slice(tokStart, tokEnd);
    const rawNoTrail = rawTok.replace(/[,;.)]+$/, '');
    if (IPV6_RE.test(rawNoTrail)) continue;

    const tok = text.slice(stripped.start, stripped.end);

    // Check assignment `LHS=RHS` at first `=` only when LHS looks like key or flag.
    const eqIdx = tok.indexOf('=');
    if (eqIdx > 0 && eqIdx < tok.length - 1 && tok[eqIdx + 1] !== '=') {
      const lhs = tok.slice(0, eqIdx);
      if (ASSIGN_LHS_RE.test(lhs)) {
        const rhsRawStart = stripped.start + eqIdx + 1;
        const rhsRawEnd = stripped.end;
        const rhsStripped = stripOuterWrapperDelimiters(text, rhsRawStart, rhsRawEnd);
        if (
          rhsStripped.end > rhsStripped.start &&
          !overlapsMergedSpan(rhsStripped.start, rhsStripped.end, skipSpans)
        ) {
          const rhs = text.slice(rhsStripped.start, rhsStripped.end);
          hits.push(
            ...collectStatisticalRunHits(
              text,
              rhsStripped.start,
              rhs,
              compiledRules,
              statsOpts,
              true,
              skipSpans,
            ),
          );
        }
        continue;
      }
    }

    // Handle broken JSON `"key":"value"` without space after colon, but only while the
    // part after the colon is one value; otherwise the token concatenates several values
    // and must be cut at the structural delimiters below.
    const colonQuote = tok.indexOf(':"');
    if (colonQuote > 0) {
      const valPartStart = stripped.start + colonQuote + 2;
      const valPartEnd = tok.endsWith('"') ? stripped.end - 1 : stripped.end;
      const val = valPartEnd > valPartStart ? text.slice(valPartStart, valPartEnd) : '';
      if (val.length > 0 && !FRAGMENT_DELIMITER_RE.test(val)) {
        hits.push(
          ...collectStatisticalRunHits(
            text,
            valPartStart,
            val,
            compiledRules,
            statsOpts,
            true,
            skipSpans,
          ),
        );
        continue;
      }
    }

    hits.push(
      ...collectStatisticalRunHits(
        text,
        stripped.start,
        tok,
        compiledRules,
        statsOpts,
        false,
        skipSpans,
      ),
    );
  }

  return hits;
}
