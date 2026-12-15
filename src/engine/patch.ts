import { readFileSync } from 'node:fs';
import { parseDocument } from 'yaml';
import type { FormatRule, RuleFile } from '../contracts.ts';
import { compilePathSegments, normalizeKey } from './rules.ts';

type Row = Record<string, unknown>;
type Fields = { fields: Record<string, Spec>; required: string[] };
type List = { identity: string[]; item: Fields };
type Spec = 'text' | 'flags' | 'group' | 'entropy' | 'boolean' | 'strings' | Fields | List;

function list(key: string, fields: Fields['fields'], ...required: string[]): List {
  return { identity: key === 'command' ? ['command', 'subcommand'] : [key], item: { fields, required: [key, ...required] } };
}

const cliFlags = list('command', { command: 'text', subcommand: 'text', flags: 'strings' }, 'flags');
const pattern = { id: 'text', pattern: 'text', flags: 'flags' } as const;
const formats = list('id', {
  ...pattern, source: 'text', secretGroup: 'group', keywords: 'strings', requireContext: 'strings',
  validate: 'text', entropy: 'entropy',
  allowlist: { fields: { regexes: 'strings', stopwords: 'strings' }, required: [] },
}, 'pattern', 'source');
const schema: Fields = {
  fields: {
    generic: {
      fields: { keys: 'strings', envSuffixes: 'strings', headers: 'strings', queryParams: 'strings', cliFlags },
      required: ['keys', 'envSuffixes', 'headers', 'queryParams', 'cliFlags'],
    },
    software: list('id', {
      id: 'text', sources: list('url', { url: 'text', version: 'text' }),
      paths: list('path', { path: 'text', note: 'text' }),
      envVars: 'strings', cliFlags, wholeFiles: 'strings', pending: 'boolean',
    }, 'sources', 'paths'),
    formats,
    gitleaks: formats,
    notSecret: {
      fields: { keys: 'strings', formats: list('id', pattern, 'pattern') },
      required: ['keys', 'formats'],
    },
    noSecrets: list('software', { software: 'text', reason: 'text' }, 'reason'),
  },
  required: ['generic', 'software', 'formats', 'gitleaks', 'notSecret', 'noSecrets'],
};

class PatchError extends Error {}

function invalid(at: string, reason: string): never {
  throw new PatchError(`Invalid rules patch at ${at}: ${reason}`);
}

function object(value: unknown): value is Row {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function strings(value: unknown, at: string): string[] {
  if (!Array.isArray(value) || value.some(item => typeof item !== 'string' || !item.trim())) {
    invalid(at, 'expected non-empty strings in an array');
  }
  return [...value];
}

function editStrings(base: string[], patch: Row, at: string): string[] {
  const keys = Object.keys(patch);
  if (!keys.length || keys.some(key => key !== '$add' && key !== '$remove')) invalid(at, 'expected $add or $remove');
  const add = '$add' in patch ? strings(patch.$add, at) : [];
  const remove = new Set('$remove' in patch ? strings(patch.$remove, at) : []);
  if (add.some(item => remove.has(item))) invalid(at, 'conflicting $add and $remove');
  return [...new Set([...base.filter(item => !remove.has(item)), ...add])];
}

function mergeList(spec: List, base: Row[], patch: unknown, at: string, literal: boolean): Row[] {
  if (!Array.isArray(patch)) invalid(at, 'expected an array');
  const identity = (row: Row) => JSON.stringify(spec.identity.map(key => row[key]));
  const rows = new Map(base.map(row => [identity(row), row]));
  const seen = new Set<string>();
  for (const [index, row] of patch.entries()) {
    const location = `${at}[${index}]`;
    if (!object(row)) invalid(location, 'expected an object');
    for (const key of spec.identity) {
      if (key === 'subcommand' && !(key in row)) continue;
      const value = row[key];
      if (typeof value !== 'string' || !value.trim()) invalid(location, `expected ${key}`);
    }
    const id = identity(row);
    if (seen.has(id)) invalid(location, 'duplicate identity');
    seen.add(id);
    if (!literal && '$delete' in row) {
      if (row.$delete !== true || Object.keys(row).some(key => key !== '$delete' && !spec.identity.includes(key))) {
        invalid(location, 'expected only identity and $delete: true');
      }
      if (!rows.delete(id)) invalid(location, 'missing deletion target');
    } else {
      rows.set(id, mergeObject(spec.item, rows.get(id) ?? {}, row, location, literal));
    }
  }
  return [...rows.values()];
}

function mergeObject(spec: Fields, base: Row, patch: Row, at: string, literal: boolean): Row {
  const result = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    if (!Object.hasOwn(spec.fields, key)) invalid(at, 'unknown field');
    result[key] = merge(spec.fields[key], base[key], value, `${at}.${key}`, literal);
  }
  for (const key of spec.required) {
    if (!Object.hasOwn(result, key)) invalid(at, `missing ${key}`);
  }
  return result;
}

// Literal values (the baseline or a $replace payload) cannot contain patch directives.
function merge(spec: Spec, base: unknown, value: unknown, at: string, literal: boolean): unknown {
  if (!literal && object(value) && '$replace' in value) {
    if (Object.keys(value).length !== 1) invalid(at, 'cannot combine $replace with other fields');
    return merge(spec, undefined, value.$replace, at, true);
  }
  if (typeof spec === 'object') {
    if ('identity' in spec) return mergeList(spec, Array.isArray(base) ? base : [], value, at, literal);
    if (!object(value)) invalid(at, 'expected an object');
    return mergeObject(spec, object(base) ? base : {}, value, at, literal);
  }
  switch (spec) {
    case 'strings':
      if (!literal && object(value)) return editStrings(Array.isArray(base) ? base : [], value, at);
      return strings(value, at);
    case 'text': if (typeof value === 'string' && value.trim()) return value; break;
    case 'flags': if (typeof value === 'string') return value; break;
    case 'group': if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value; break;
    case 'entropy': if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return value; break;
    case 'boolean': if (typeof value === 'boolean') return value; break;
  }
  invalid(at, `invalid ${spec}`);
}

function validate(rules: RuleFile, imported: FormatRule[]) {
  const exempt = new Set(rules.notSecret.keys.map(normalizeKey));
  if (rules.generic.keys.some(key => exempt.has(normalizeKey(key)))) invalid('generic.keys', 'conflicts with notSecret.keys');
  const ids = new Set<string>();
  for (const rule of [...rules.formats, ...imported]) {
    if (ids.has(rule.id)) invalid('formats', 'duplicate id across formats and gitleaks');
    ids.add(rule.id);
    if (rule.validate && rule.validate !== 'cloudflared-tunnel-token') invalid('formats.validate', 'unknown validator');
    // An empty first alternative exposes the capture count without matching user data.
    const match = new RegExp(`(?:)|${rule.pattern}`, rule.flags).exec('')!;
    if ((rule.secretGroup ?? 0) >= match.length) invalid('formats.secretGroup', 'capture group out of range');
    for (const regex of rule.allowlist?.regexes ?? []) new RegExp(regex);
  }
  for (const rule of rules.notSecret.formats) new RegExp(rule.pattern, rule.flags);
  for (const sw of rules.software) {
    if (sw.pending && sw.paths.length) invalid('software.paths', 'pending software cannot have paths');
    for (const { path } of sw.paths) {
      if (!compilePathSegments(path).length) invalid('software.paths', 'empty path');
    }
  }
}

function readBaseline(rules: RuleFile, formats: FormatRule[]): Row {
  const { version, ...baseline } = rules;
  if (version !== 1) invalid('baseline', 'expected version 1');
  return mergeObject(schema, {}, { ...baseline, gitleaks: formats }, 'baseline', true);
}

function validateMerged(rules: RuleFile, formats: FormatRule[]): void {
  try {
    validate(rules, formats);
  } catch (error) {
    if (error instanceof PatchError) throw error;
    invalid('root', 'invalid regular expression or path');
  }
}

/** Check externally supplied rules when no overlay is configured. */
export function validateRuleFiles(rules: RuleFile, formats: FormatRule[]): void {
  readBaseline(rules, formats);
  validateMerged(rules, formats);
}

/** Apply a versioned YAML overlay without changing either input or exposing rule values in errors. */
export function loadRulesPatch(path: string, rules: RuleFile, formats: FormatRule[]): { rules: RuleFile; formats: FormatRule[] } {
  const doc = parseDocument(readFileSync(path, 'utf8'), { prettyErrors: false });
  if (doc.errors.length || doc.warnings.length) invalid('root', 'invalid YAML');
  const patch: unknown = doc.toJS();
  if (!object(patch) || patch.version !== 1) invalid('root', 'expected version 1');
  const { version, ...changes } = patch;
  const base = readBaseline(rules, formats);
  const { gitleaks, ...fields } = mergeObject(schema, base, changes, 'root', false);
  const result = { rules: { version, ...fields } as RuleFile, formats: gitleaks as FormatRule[] };
  validateMerged(result.rules, result.formats);
  return result;
}