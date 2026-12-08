import type { FormatRule } from '../contracts.ts';
import { ensureGlobalFlag } from './rules.ts';

export interface ObjectScope {
  id: number;
  start: number;
  end: number;
}

export interface CompiledFormatRule {
  id: string;
  regex: RegExp;
  secretGroup: number;
  entropy?: number;
  keywords?: string[];
  requireContext?: string[];
  validate?: string;
  allowRegexes: RegExp[];
  allowStopwords: string[];
}

export interface FormatHit {
  start: number;
  end: number;
  value: string;
  ruleId: string;
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STD_BASE64_RE = /^[A-Za-z0-9+/]+=*$/;

/**
 * Validate a cloudflared tunnel token:
 * standard base64 decoding to a JSON object containing string `a`, `s`, and UUID `t`.
 */
export function validateCloudflaredTunnelToken(candidate: string): boolean {
  if (!STD_BASE64_RE.test(candidate)) return false;
  const decoded = Buffer.from(candidate, 'base64').toString('utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    // Not JSON, so not a tunnel token.
    return false;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return false;
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.a !== 'string' || obj.a.length === 0) return false;
  if (typeof obj.s !== 'string' || obj.s.length === 0) return false;
  if (typeof obj.t !== 'string' || !UUID_RE.test(obj.t)) return false;
  return true;
}

function runValidator(name: string, value: string): boolean {
  if (name === 'cloudflared-tunnel-token') {
    return validateCloudflaredTunnelToken(value);
  }
  return true;
}

/**
 * Calculate Shannon entropy (bits per character) of a candidate secret,
 * matching gitleaks' `shannonEntropy`.
 */
export function shannonEntropy(data: string): number {
  if (data.length === 0) return 0;
  const counts = new Map<string, number>();
  let len = 0;
  for (const ch of data) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
    len++;
  }
  const invLen = 1 / len;
  let entropy = 0;
  for (const count of counts.values()) {
    const freq = count * invLen;
    entropy -= freq * Math.log2(freq);
  }
  return entropy;
}

export function compileFormatRules(rules: FormatRule[]): CompiledFormatRule[] {
  const allowRegexCache = new Map<string, RegExp>();
  const getAllowRegex = (pattern: string): RegExp => {
    let re = allowRegexCache.get(pattern);
    if (!re) {
      re = new RegExp(pattern);
      allowRegexCache.set(pattern, re);
    }
    return re;
  };

  return rules.map((rule) => {
    const rawFlags = ensureGlobalFlag(rule.flags);
    const flagsWithIndices = rawFlags.includes('d') ? rawFlags : rawFlags + 'd';
    return {
      id: rule.id,
      regex: new RegExp(rule.pattern, flagsWithIndices),
      secretGroup: rule.secretGroup ?? 0,
      entropy: rule.entropy,
      keywords: rule.keywords?.map((k) => k.toLowerCase()),
      requireContext: rule.requireContext?.map((k) => k.toLowerCase()),
      validate: rule.validate,
      allowRegexes: (rule.allowlist?.regexes ?? []).map(getAllowRegex),
      allowStopwords: (rule.allowlist?.stopwords ?? []).map((s) => s.toLowerCase()),
    };
  });
}

function getLineBounds(text: string, pos: number): [number, number] {
  let start = text.lastIndexOf('\n', pos > 0 ? pos - 1 : 0);
  start = start === -1 ? 0 : start + 1;
  let end = text.indexOf('\n', pos);
  if (end === -1) end = text.length;
  return [start, end];
}

function findInnermostScope(
  scopes: ObjectScope[],
  start: number,
  end: number,
): ObjectScope | undefined {
  let best: ObjectScope | undefined;
  for (const s of scopes) {
    if (s.start <= start && s.end >= end) {
      if (!best || (s.end - s.start) < (best.end - best.start)) {
        best = s;
      }
    }
  }
  return best;
}

export function scanFormatRules(
  text: string,
  lowerText: string,
  compiledRules: CompiledFormatRule[],
  scopes: ObjectScope[],
): FormatHit[] {
  const hits: FormatHit[] = [];

  for (const rule of compiledRules) {
    if (rule.keywords && rule.keywords.length > 0) {
      let hasKw = false;
      for (const kw of rule.keywords) {
        if (lowerText.includes(kw)) {
          hasKw = true;
          break;
        }
      }
      if (!hasKw) continue;
    }

    const re = rule.regex;
    re.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = re.exec(text)) !== null) {
      if (match[0].length === 0) {
        re.lastIndex++;
        continue;
      }

      let secretStart = match.index;
      let secretEnd = match.index + match[0].length;
      let secretValue = match[0];

      if (rule.secretGroup > 0) {
        const groupSpan = match.indices?.[rule.secretGroup];
        const groupText = match[rule.secretGroup];
        if (!groupSpan || groupText === undefined) {
          continue;
        }
        secretStart = groupSpan[0];
        secretEnd = groupSpan[1];
        secretValue = groupText;
      }

      // Allow adjacent matches when a trailing delimiter outside secretGroup was consumed.
      const matchEnd = match.index + match[0].length;
      if (secretEnd < matchEnd && secretEnd > match.index) {
        re.lastIndex = secretEnd;
      }

      if (secretValue.length === 0) continue;

      if (rule.entropy !== undefined && rule.entropy > 0) {
        if (shannonEntropy(secretValue) <= rule.entropy) {
          continue;
        }
      }

      if (rule.allowStopwords.length > 0) {
        const lowerSecret = secretValue.toLowerCase();
        let stopped = false;
        for (const sw of rule.allowStopwords) {
          if (lowerSecret.includes(sw)) {
            stopped = true;
            break;
          }
        }
        if (stopped) continue;
      }

      if (rule.allowRegexes.length > 0) {
        let allowed = false;
        for (const ar of rule.allowRegexes) {
          if (ar.test(secretValue)) {
            allowed = true;
            break;
          }
        }
        if (allowed) continue;
      }

      if (rule.validate && !runValidator(rule.validate, secretValue)) {
        continue;
      }

      if (rule.requireContext && rule.requireContext.length > 0) {
        const [lineStart, lineEnd] = getLineBounds(text, secretStart);
        const lineLower = lowerText.slice(lineStart, lineEnd);
        let ctxFound = rule.requireContext.some((kw) => lineLower.includes(kw));

        if (!ctxFound && scopes.length > 0) {
          const scope = findInnermostScope(scopes, secretStart, secretEnd);
          if (scope) {
            const scopeLower = lowerText.slice(scope.start, scope.end);
            ctxFound = rule.requireContext.some((kw) => scopeLower.includes(kw));
          }
        }
        if (!ctxFound) continue;
      }

      hits.push({
        start: secretStart,
        end: secretEnd,
        value: secretValue,
        ruleId: `format:${rule.id}`,
      });
    }
  }

  return hits;
}
