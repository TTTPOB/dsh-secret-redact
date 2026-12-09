import { HANDLE_PATTERN, SHELL_SAFE } from '../contracts.ts';
import type { RestoreResult, Vault } from '../contracts.ts';

/**
 * Restore all complete, known `[::redaction__<id>]` handles in `text`.
 * Partial or malformed handle fragments are left untouched.
 */
const HANDLE_GLOBAL_RE = new RegExp(HANDLE_PATTERN.source, 'g');

export function restoreText(text: string, vault: Vault): RestoreResult {
  const unresolvedSet = new Set<string>();
  const shellUnsafeSet = new Set<string>();
  const restoredSet = new Set<string>();
  const re = HANDLE_GLOBAL_RE;
  re.lastIndex = 0;

  let out = '';
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = re.exec(text)) !== null) {
    const fullHandle = match[0];
    const id = match[1];
    const original = vault.get(id);

    out += text.slice(lastIndex, match.index);
    if (original === undefined) {
      unresolvedSet.add(fullHandle);
      out += fullHandle;
    } else {
      if (!SHELL_SAFE.test(original)) {
        shellUnsafeSet.add(original);
      }
      restoredSet.add(original);
      out += original;
    }
    lastIndex = match.index + fullHandle.length;
  }

  out += text.slice(lastIndex);

  return {
    value: out,
    unresolved: [...unresolvedSet],
    shellUnsafe: [...shellUnsafeSet],
    restoredValues: [...restoredSet],
  };
}
