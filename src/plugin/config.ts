import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Context } from '@deepseek-ai/cordis';
import type {} from '@deepseek-ai/dsh-app-boot';
import Schema from '@deepseek-ai/schemastery';
import type { StatisticalOptions } from '../contracts.ts';

export const DEFAULT_PRESERVE_HANDLE_TOOLS = [
  'context_compress', 'invoke_tool',
  'subagent', 'subagent_fork', 'send_message', 'workflow', 'ralph',
  'team_task_create', 'team_task_update', 'todo_write', 'create_goal', 'update_goal',
  'schedule_create', 'schedule_edit', 'exit_plan_mode', 'ask_user_question',
  // These forward arguments into another model request (search, OAR agents, Stagehand).
  'web_search', 'subagent_oar', 'stagehand_act', 'stagehand_observe', 'stagehand_extract',
] as const;

export interface PluginConfig {
  /** Enable or disable credential redaction and system prompt injection (default true). */
  enabled?: boolean;
  /** Directory storing the HMAC key and vault log (default under DSH_HOME). */
  vaultDir?: string;
  /** Path to the YAML rule file (default package rules/redaction-rules.yaml). */
  rulesPath?: string;
  /** Path to the imported gitleaks JSON rules (default package rules/gitleaks.generated.json). */
  formatsPath?: string;
  /** YAML patch applied after loading both base rule files. */
  rulesPatchPath?: string;
  /** Tool names whose arguments must retain handles even during execution. */
  preserveHandleTools?: string[];
  /** Tool names added to preserveHandleTools without replacing its defaults. */
  extraPreserveHandleTools?: string[];
  /** Statistical detector parameter overrides. */
  statistical?: Partial<StatisticalOptions>;
}

export const Config: Schema<PluginConfig> = Schema.object({
  enabled: Schema.boolean().default(true),
  vaultDir: Schema.string().min(1),
  rulesPath: Schema.string().min(1),
  formatsPath: Schema.string().min(1),
  rulesPatchPath: Schema.string().min(1),
  preserveHandleTools: Schema.array(Schema.string().min(1)).default([...DEFAULT_PRESERVE_HANDLE_TOOLS]),
  extraPreserveHandleTools: Schema.array(Schema.string().min(1)).default([]),
  statistical: Schema.object({
    minLength: Schema.number().min(1),
    maxCharsPerToken: Schema.number().min(0.1),
    maxWordyShare: Schema.number().min(0).max(1),
  }),
});

/** Verbatim system prompt section injected when the plugin is enabled. */
export const CREDENTIAL_REDACTION_PROMPT_SECTION = `# Credential redaction

Tool output and agent messages pass through a credential redactor before you see them. Values that look like credentials are replaced with handles of the form \`[::redaction__<hex id>]\`. The same value always gets the same handle, so two identical handles refer to the same value.

- Use a handle wherever you need its value. Tools that use credentials for local execution restore complete handles in their string arguments immediately before execution. Tools that save or pass on model-visible text, such as context compression, delegation, messaging, and scheduling, keep handles as written. In run_code, only actual inner tool arguments are checked and restored where applicable; the program source is not rewritten. Copy the whole handle; a truncated or altered handle cannot be restored.
- A registered tool call is rejected if its arguments contain an unknown complete handle. A bash command is also rejected if restoring a handle would insert characters bash interprets (quoting, expansion, globbing, or separators). Tell the user if that blocks the task.
- Do not try to recover a redacted value. Do not decode, encode, split, reverse, hash, or transform it, and do not print it through another tool or format. If a task needs the plaintext, ask the user.
- Redaction is best-effort and can miss credentials. Do not print whole configuration or credential files; extract only the fields you need (for example with jq), and keep error output from echoing file contents.
- When you write a placeholder for a credential, use \`<UPPER_SNAKE_CASE>\` (for example \`<API_KEY>\`) or a variable reference such as \`\${API_KEY}\`; other placeholder text may be redacted.`;

function expandHome(path: string): string {
  if (path === '~') return homedir();
  if (path.startsWith('~/') || path.startsWith('~\\')) {
    return join(homedir(), path.slice(2));
  }
  return path;
}

/** Resolve DSH_HOME with the same precedence as DSH core (explicit env var, else ~/.dsh). */
export function resolveDshHome(env: Record<string, string | undefined> = process.env): string {
  const fromEnv = env['DSH_HOME'];
  const base = fromEnv !== undefined && fromEnv.trim().length > 0 ? fromEnv : join(homedir(), '.dsh');
  return resolve(expandHome(base));
}

/** Resolve the vault directory, preferring config, then profileContext.home, then DSH_HOME. */
export function resolveVaultDir(ctx: Context, configured?: string): string {
  if (configured !== undefined) return resolve(expandHome(configured));
  const profileHome = (ctx.get('profileContext') as { home?: string } | undefined)?.home;
  const dshHome = profileHome !== undefined && profileHome.trim().length > 0
    ? resolve(expandHome(profileHome))
    : resolveDshHome();
  return join(dshHome, 'plugins', 'dsh-secret-redact', 'vault');
}

export function defaultRulesPath(): string {
  return fileURLToPath(new URL('../../rules/redaction-rules.yaml', import.meta.url));
}

export function defaultFormatsPath(): string {
  return fileURLToPath(new URL('../../rules/gitleaks.generated.json', import.meta.url));
}
