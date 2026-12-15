import { readFileSync } from 'node:fs';
import { parseDocument } from 'yaml';
import type { FormatRule, RuleFile } from '../contracts.ts';
import { validateRuleFiles } from './patch.ts';

/** Load and parse `rules/redaction-rules.yaml`. */
export function loadRuleFile(path: string): RuleFile {
  const doc = parseDocument(readFileSync(path, 'utf8'), { prettyErrors: false });
  if (doc.errors.length || doc.warnings.length) throw new Error('Invalid rule file: invalid YAML');
  const parsed = doc.toJS() as Partial<RuleFile>;
  if (!parsed || parsed.version !== 1) {
    throw new Error(`Invalid rule file at ${path}: expected version 1`);
  }
  if ('gitleaks' in parsed) throw new Error('Invalid rule file: gitleaks belongs in a patch');
  for (const section of [parsed.generic, parsed.notSecret]) {
    if (section !== undefined && (!section || typeof section !== 'object' || Array.isArray(section))) {
      throw new Error('Invalid rule file: generic and notSecret must be mappings');
    }
  }
  // Preserve explicit nulls and unknown fields for validation; only omissions get defaults.
  const rules: RuleFile = {
    software: [], formats: [], noSecrets: [],
    ...parsed,
    version: 1,
    generic: { keys: [], envSuffixes: [], headers: [], queryParams: [], cliFlags: [], ...parsed.generic },
    notSecret: { keys: [], formats: [], ...parsed.notSecret },
  };
  validateRuleFiles(rules, []);
  return rules;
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
