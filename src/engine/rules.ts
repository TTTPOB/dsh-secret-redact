import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename } from 'node:path';
import { parse as parseYaml } from 'yaml';
import type {
  CliFlagRule,
  FormatRule,
  RuleFile,
} from '../contracts.ts';

/**
 * Normalize a key name into lower snake_case:
 * split camelCase and acronym boundaries first, then convert hyphens/spaces to underscores.
 */
export function normalizeKey(key: string): string {
  return key
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/[-\s]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
}

export type PathSegment =
  | { kind: 'key'; key: string }
  | { kind: 'wildcardKey' }
  | { kind: 'anyIndex' }
  | { kind: 'filter'; field: string; value: string };

export interface CompiledPathRule {
  softwareId: string;
  rawPath: string;
  segments: PathSegment[];
}

export interface DocumentPathStep {
  kind: 'prop' | 'elem';
  normKey?: string;
  /** Sibling scalar values of the object value at this step (used by `[k=v]`). */
  siblings?: Record<string, string>;
}

/**
 * Parse a dotted PathRule string such as `listeners[type=hysteria2].users.*`
 * into typed matching segments.
 */
export function compilePathSegments(rawPath: string): PathSegment[] {
  const segments: PathSegment[] = [];
  let i = 0;
  const len = rawPath.length;

  while (i < len) {
    if (rawPath[i] === '.') {
      i++;
      continue;
    }
    if (rawPath[i] === '[') {
      const close = rawPath.indexOf(']', i + 1);
      if (close === -1) {
        throw new Error(`Invalid PathRule (unclosed '['): ${rawPath}`);
      }
      const inner = rawPath.slice(i + 1, close).trim();
      if (inner === '*') {
        segments.push({ kind: 'anyIndex' });
      } else {
        const eq = inner.indexOf('=');
        if (eq === -1) {
          throw new Error(`Invalid PathRule bracket filter: ${rawPath}`);
        }
        const field = normalizeKey(inner.slice(0, eq));
        const value = inner.slice(eq + 1).trim();
        segments.push({ kind: 'filter', field, value });
      }
      i = close + 1;
      continue;
    }

    let end = i;
    while (end < len && rawPath[end] !== '.' && rawPath[end] !== '[') {
      end++;
    }
    const token = rawPath.slice(i, end).trim();
    if (token === '*') {
      segments.push({ kind: 'wildcardKey' });
    } else if (token.length > 0) {
      segments.push({ kind: 'key', key: normalizeKey(token) });
    }
    i = end;
  }

  return segments;
}

/**
 * Match a compiled PathRule against a document node's path steps.
 * Supports `[k=v]` filters on array elements AND on object-valued map entries (e.g. INI sections).
 */
export function matchPathSegments(
  segments: PathSegment[],
  steps: DocumentPathStep[],
): boolean {
  return matchFrom(segments, 0, steps, 0);
}

function matchFrom(
  segments: PathSegment[],
  si: number,
  steps: DocumentPathStep[],
  di: number,
): boolean {
  if (si === segments.length && di === steps.length) {
    return true;
  }
  if (si === segments.length || di === steps.length) {
    return false;
  }

  const seg = segments[si];
  const step = steps[di];

  switch (seg.kind) {
    case 'key': {
      if (step.kind !== 'prop' || step.normKey !== seg.key) return false;
      return matchFrom(segments, si + 1, steps, di + 1);
    }
    case 'wildcardKey': {
      if (step.kind !== 'prop') return false;
      return matchFrom(segments, si + 1, steps, di + 1);
    }
    case 'anyIndex': {
      if (step.kind !== 'elem') return false;
      return matchFrom(segments, si + 1, steps, di + 1);
    }
    case 'filter': {
      if (step.kind === 'elem') {
        if (!step.siblings || step.siblings[seg.field] !== seg.value) {
          return false;
        }
        return matchFrom(segments, si + 1, steps, di + 1);
      }
      if (step.kind === 'prop' && step.siblings && step.siblings[seg.field] === seg.value) {
        return matchFrom(segments, si + 1, steps, di);
      }
      return false;
    }
  }
}

export interface CompiledWholeFileRule {
  softwareId: string;
  pattern: string;
  match: (filePath: string) => boolean;
}

/** Compile a glob pattern (supporting `~`, `**`, `*`, `?`) for file paths. */
export function compileWholeFileGlob(
  pattern: string,
  homeDir = homedir(),
): (filePath: string) => boolean {
  let expanded = pattern.replace(/\\/g, '/');
  if (expanded === '~') {
    expanded = homeDir.replace(/\\/g, '/');
  } else if (expanded.startsWith('~/')) {
    expanded = homeDir.replace(/\\/g, '/').replace(/\/+$/, '') + expanded.slice(1);
  }

  const hasSlash = expanded.includes('/');
  const regexBody = globToRegexBody(expanded);

  if (!hasSlash) {
    const re = new RegExp(`^${regexBody}$`);
    return (filePath: string) => re.test(basename(filePath));
  }
  if (expanded.startsWith('/')) {
    const re = new RegExp(`^${regexBody}$`);
    return (filePath: string) => re.test(filePath.replace(/\\/g, '/'));
  }
  const re = new RegExp(`(?:^|/)${regexBody}$`);
  return (filePath: string) => re.test(filePath.replace(/\\/g, '/'));
}

function globToRegexBody(glob: string): string {
  let out = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      out += '\\' + ch;
    } else {
      out += ch;
    }
  }
  return out;
}

export interface CompiledRules {
  genericKeys: Set<string>;
  envSuffixes: string[];
  headers: Set<string>;
  queryParams: Set<string>;
  softwareEnvVars: Map<string, string>;
  pathRules: CompiledPathRule[];
  cliFlags: (CliFlagRule & { ruleId: string })[];
  wholeFiles: CompiledWholeFileRule[];
  notSecretKeys: Set<string>;
  notSecretFormats: { id: string; regex: RegExp; exactRegex: RegExp }[];
}

export function compileRules(rules: RuleFile): CompiledRules {
  const notSecretKeys = new Set(
    (rules.notSecret?.keys ?? []).map((k) => normalizeKey(k)),
  );

  const genericKeys = new Set<string>();
  for (const k of rules.generic?.keys ?? []) {
    const nk = normalizeKey(k);
    if (!notSecretKeys.has(nk)) genericKeys.add(nk);
  }

  const headers = new Set<string>(
    (rules.generic?.headers ?? []).map((h) => h.trim().toLowerCase()),
  );

  const queryParams = new Set<string>();
  for (const q of rules.generic?.queryParams ?? []) {
    const nq = normalizeKey(q);
    if (!notSecretKeys.has(nq)) queryParams.add(nq);
  }

  const softwareEnvVars = new Map<string, string>();
  const pathRules: CompiledPathRule[] = [];
  const wholeFiles: CompiledWholeFileRule[] = [];
  const cliFlags: (CliFlagRule & { ruleId: string })[] = [];

  for (const cf of rules.generic?.cliFlags ?? []) {
    cliFlags.push({
      ...cf,
      ruleId: `generic:cli:${cf.command}${cf.subcommand ? ':' + cf.subcommand : ''}`,
    });
  }

  for (const sw of rules.software ?? []) {
    for (const p of sw.paths ?? []) {
      pathRules.push({
        softwareId: sw.id,
        rawPath: p.path,
        segments: compilePathSegments(p.path),
      });
    }
    for (const ev of sw.envVars ?? []) {
      if (!softwareEnvVars.has(ev)) {
        softwareEnvVars.set(ev, sw.id);
      }
    }
    for (const cf of sw.cliFlags ?? []) {
      cliFlags.push({
        ...cf,
        ruleId: `software:${sw.id}:cli:${cf.command}${cf.subcommand ? ':' + cf.subcommand : ''}`,
      });
    }
    for (const wf of sw.wholeFiles ?? []) {
      wholeFiles.push({
        softwareId: sw.id,
        pattern: wf,
        match: compileWholeFileGlob(wf),
      });
    }
  }

  const notSecretFormats = (rules.notSecret?.formats ?? []).map((f) => {
    const globalFlags = ensureGlobalFlag(f.flags);
    const scanFlags = globalFlags.includes('d') ? globalFlags : globalFlags + 'd';
    const exactFlags = globalFlags.replace(/[gd]/g, '');
    return {
      id: f.id,
      regex: new RegExp(f.pattern, scanFlags),
      exactRegex: new RegExp(`^(?:${f.pattern})$`, exactFlags),
    };
  });

  return {
    genericKeys,
    envSuffixes: rules.generic?.envSuffixes ?? [],
    headers,
    queryParams,
    softwareEnvVars,
    pathRules,
    cliFlags,
    wholeFiles,
    notSecretKeys,
    notSecretFormats,
  };
}

export function ensureGlobalFlag(flags?: string): string {
  const base = flags ?? '';
  return base.includes('g') ? base : base + 'g';
}

/** Load and parse `rules/redaction-rules.yaml`. */
export function loadRuleFile(path: string): RuleFile {
  const raw = readFileSync(path, 'utf8');
  const parsed = parseYaml(raw) as RuleFile;
  if (!parsed || parsed.version !== 1) {
    throw new Error(`Invalid rule file at ${path}: expected version 1`);
  }
  return {
    version: 1,
    generic: {
      keys: parsed.generic?.keys ?? [],
      envSuffixes: parsed.generic?.envSuffixes ?? [],
      headers: parsed.generic?.headers ?? [],
      queryParams: parsed.generic?.queryParams ?? [],
      cliFlags: parsed.generic?.cliFlags ?? [],
    },
    software: parsed.software ?? [],
    formats: parsed.formats ?? [],
    notSecret: {
      keys: parsed.notSecret?.keys ?? [],
      formats: parsed.notSecret?.formats ?? [],
    },
    noSecrets: parsed.noSecrets ?? [],
  };
}

/** Load and parse `rules/gitleaks.generated.json`. */
export function loadFormatRules(path: string): FormatRule[] {
  const raw = readFileSync(path, 'utf8');
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed)) {
    throw new Error(`Invalid format rules at ${path}: expected JSON array`);
  }
  return parsed as FormatRule[];
}
