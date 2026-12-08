import type { Context } from '@deepseek-ai/cordis';
import {
  createFileVault,
  createRedactor,
  loadFormatRules,
  loadRuleFile,
} from '../engine/index.ts';
import {
  Config,
  CREDENTIAL_REDACTION_PROMPT_SECTION,
  defaultFormatsPath,
  defaultRulesPath,
  resolveVaultDir,
  type PluginConfig,
} from './config.ts';
import { wireSecretRedactor } from './wire.ts';

export const name = 'dsh-secret-redact';
export const inject = ['tools'];

export {
  Config,
  CREDENTIAL_REDACTION_PROMPT_SECTION,
  defaultFormatsPath,
  defaultRulesPath,
  resolveDshHome,
  resolveVaultDir,
  type PluginConfig,
} from './config.ts';
export { wireSecretRedactor, type WireOptions } from './wire.ts';

/**
 * DSH Cordis plugin entrypoint: loads redaction rules, gitleaks formats, and the
 * persistent file vault at startup, then wires prompt, pre-execute, execute,
 * post-execute, and pre-step hooks.
 */
export function apply(ctx: Context, config: PluginConfig = {}): void {
  if (config.enabled === false) {
    return;
  }

  const rules = loadRuleFile(config.rulesPath ?? defaultRulesPath());
  const formats = loadFormatRules(config.formatsPath ?? defaultFormatsPath());
  const vault = createFileVault(resolveVaultDir(ctx, config.vaultDir));
  const redactor = createRedactor({
    rules,
    formats,
    vault,
    ...(config.statistical !== undefined ? { statistical: config.statistical } : {}),
  });

  wireSecretRedactor(ctx, redactor, {
    preserveHandleTools: [...(config.preserveHandleTools ?? []), ...(config.extraPreserveHandleTools ?? [])],
  });
}
