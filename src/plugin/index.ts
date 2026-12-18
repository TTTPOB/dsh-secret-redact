import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { Context } from '@deepseek-ai/cordis';
import { loadRulesPatch, validateRuleFiles } from '../engine/patch.ts';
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
export const version: string = (JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { version: string }).version;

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

  const vault = createFileVault(resolveVaultDir(ctx, config.vaultDir));
  const sessionValues = new Map<string | undefined, Set<string>>();
  const { rulesPath, formatsPath, rulesPatchPath } = config;
  const external = [rulesPath, formatsPath, rulesPatchPath].filter(path => path !== undefined);
  const compile = () => {
    // Parser and RegExp errors can contain the rule text. Never forward them to Cordis.
    try {
      const rules = loadRuleFile(rulesPath ?? defaultRulesPath());
      const formats = loadFormatRules(formatsPath ?? defaultFormatsPath());
      let merged = { rules, formats };
      if (rulesPatchPath !== undefined) {
        merged = loadRulesPatch(rulesPatchPath, rules, formats);
      } else if (external.length) {
        validateRuleFiles(rules, formats);
      }
      return createRedactor({ ...merged, vault, sessionValues, statistical: config.statistical });
    } catch {
      throw new Error('Failed to load redaction rules. Check rulesPath, formatsPath and rulesPatchPath.');
    }
  };
  const redactor = compile();

  if (external.length) {
    ctx.inject(['hmr'], async (owner) => {
      const hmr: {
        watchConfig(path: string, refresh: () => Promise<void>): Promise<() => Promise<void>>;
      } = owner.get('hmr');
      const refresh = async () => {
        try {
          // Keep the object already captured by the hooks; swap only after compilation succeeds.
          Object.assign(redactor, compile());
        } catch {
          owner.logger.warn('Failed to reload redaction rules; keeping the previous rules.');
        }
      };
      for (const path of external) {
        await owner.effect(() => hmr.watchConfig(resolve(path), refresh));
      }
    });
  }

  wireSecretRedactor(ctx, redactor, {
    preserveHandleTools: [...(config.preserveHandleTools ?? []), ...(config.extraPreserveHandleTools ?? [])],
  });
  ctx.logger?.info?.('dsh-secret-redact %s active', version);
}
