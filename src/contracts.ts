// Shared contracts between the rule data, the detection engine and the DSH plugin.
// Change this file only through the lead agent; each work stream codes against it.

/** Parsed form of rules/redaction-rules.yaml. */
export interface RuleFile {
  version: 1
  generic: GenericRules
  software: SoftwareRules[]
  /** Formats not covered by the imported gitleaks rules. */
  formats: FormatRule[]
  notSecret: NotSecretRules
  /** Software that was reviewed and holds no credentials worth a rule. */
  noSecrets: { software: string; reason: string }[]
}

export interface GenericRules {
  /** Normalized snake_case leaf key names that always hold a credential. */
  keys: string[]
  /** Upper-case environment variable suffixes such as `_PASSWORD`; matched only on upper-case names. */
  envSuffixes: string[]
  /** Lower-case HTTP header names whose value is a credential. */
  headers: string[]
  /** Normalized query parameter names whose value is a credential. */
  queryParams: string[]
  /** Credential-bearing CLI flags, bound to a command name. */
  cliFlags: CliFlagRule[]
}

export interface CliFlagRule {
  /** Executable basename, e.g. `redis-cli`. */
  command: string
  /** Optional subcommand, e.g. `login` for `gh auth login`. */
  subcommand?: string
  /** Flags whose next argument (or `=value`) is a credential, e.g. `-a`, `--pass`. */
  flags: string[]
}

export interface SoftwareRules {
  /** Stable id, e.g. `siyuan`, `mihomo`, `hysteria2`. */
  id: string
  /** Where the field list comes from: source file URL pinned to a commit or tag, or official doc URL. */
  sources: { url: string; version?: string }[]
  /** Structural field paths; see PathRule. */
  paths: PathRule[]
  envVars?: string[]
  cliFlags?: CliFlagRule[]
  /** Glob patterns (with `~` and `*`) of files whose whole content is a secret. */
  wholeFiles?: string[]
  /** True when the software was found but its credential fields are not yet researched. */
  pending?: boolean
}

/**
 * Normalized dotted path into a parsed document. Segments:
 * - `name`        exact normalized key
 * - `*`           any key (the matched value is the secret; the key itself is never masked)
 * - `[*]`         any array element
 * - `[k=v]`       array elements whose field `k` equals `v`, e.g. `listeners[type=hysteria2]`
 * Example: `auth.userpass.*`, `proxies[type=vmess].ws_opts.path`, `sync.s3.secret_key`.
 */
export interface PathRule {
  path: string
  note?: string
}

export interface FormatRule {
  id: string
  /** JavaScript RegExp source. */
  pattern: string
  flags?: string
  /** Capture group holding the secret; 0 or absent means the whole match. */
  secretGroup?: number
  /** Lower-case keywords; when present, at least one must occur in the text (gitleaks semantics). */
  keywords?: string[]
  /** Only apply when one of these context keywords occurs within the same line or object. */
  requireContext?: string[]
  /** Named post-match validator implemented in the engine, e.g. `cloudflared-tunnel-token`. */
  validate?: string
  /** Source URL backing the format. */
  source: string
  /** gitleaks-style allowlist: a candidate secret matching any regex, or containing any stopword, is ignored. */
  allowlist?: { regexes?: string[]; stopwords?: string[] }
  /** Minimum Shannon entropy (bits/char) of the extracted secret; matches at or below it are skipped (gitleaks semantics). */
  entropy?: number
}

export interface NotSecretRules {
  /** Normalized key names never treated as credentials by key-based rules. */
  keys: string[]
  /** Formats that statistical detection must skip, e.g. `git-sha1`. */
  formats: { id: string; pattern: string; flags?: string }[]
}

export type DetectionLayer = 'statistical' | 'field' | 'format' | 'known'

export interface Hit {
  /** UTF-16 offsets into the scanned text, end exclusive. */
  start: number
  end: number
  layer: DetectionLayer
  ruleId: string
}

export interface RedactOptions {
  /** Absolute path of the file the text came from, when known (e.g. the read tool); enables wholeFiles rules. */
  filePath?: string
  /** Context for nonpersistent learned values. Omit to use this redactor instance's default session. */
  sessionId?: string
  /** Original values actually restored into this tool call's arguments. */
  restoredValues?: string[]
}

export interface RedactResult {
  text: string
  hits: Hit[]
}

export interface RestoreResult {
  /** Input with every complete, known handle replaced by its original value. */
  value: string
  /** Handle-shaped substrings that are not in the vault. */
  unresolved: string[]
  /** Restored original values that fail the shell-safe charset. */
  shellUnsafe: string[]
  /** Original values substituted for complete, known handles, in first-seen order. */
  restoredValues?: string[]
}

export interface Vault {
  get(id: string): string | undefined
  /**
   * Stores the value and returns the handle id; extends the id on collision instead of overwriting.
   * The stored value is the exact source text that the handle replaced (including any escaping or
   * quoting the output used), so restore(redact(text)) === text and edit old_string matches verbatim.
   */
  put(value: string): string
  /** All stored values, for known-value propagation. */
  values(): Iterable<string>
}

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue }

/**
 * All model-facing parts of one tool result (content text blocks, structured value, error message, ...).
 * The whole result is one unit: detection runs over every part first (structured values keep their key
 * paths, so `{auth: {password: x}}` hits the field rule), every detected value enters the vault, and only
 * then are replacements projected onto every part. A value found in one part is therefore masked in all.
 */
export interface ResultParts {
  texts: string[]
  values: JsonValue[]
}

export interface Redactor {
  redact(text: string, options?: RedactOptions): RedactResult
  /**
   * Whole-result redaction; see ResultParts. Parts retain their order and unchanged values retain
   * their identity. A masked number becomes a handle string and sets changedScalarType.
   */
  redactResult(parts: ResultParts, options?: RedactOptions): { parts: ResultParts; hits: Hit[]; changedScalarType?: true }
  restore(text: string): RestoreResult
  /** Forget the session-local redaction candidates without removing vault entries. */
  releaseSession(sessionId: string): void
}

/** Statistical detector parameters; defaults are starting points to be tuned by the eval. */
export interface StatisticalOptions {
  minLength: number
  /** Per-run characters-per-token threshold below which an alphanumeric segment is non-wordy. */
  maxCharsPerToken: number
  /** Candidates whose share of wordy alphanumeric characters is at or below this value are treated as random. */
  maxWordyShare: number
}

/**
 * Engine entry points, exported from src/engine/index.ts:
 *   loadRuleFile(path: string): RuleFile
 *   loadFormatRules(path: string): FormatRule[]           // rules/gitleaks.generated.json
 *   createFileVault(dir: string): Vault                   // owns its HMAC key; files are 0600
 *   createMemoryVault(key?: Uint8Array): Vault            // for tests
 *   createRedactor(options: CreateRedactorOptions): Redactor
 */
export interface CreateRedactorOptions {
  rules: RuleFile
  /** Imported gitleaks rules; the custom formats in `rules.formats` are applied as well. */
  formats: FormatRule[]
  vault: Vault
  /** Keep per-session propagation across rule reloads within one plugin instance. */
  sessionValues?: Map<string | undefined, Set<string>>
  statistical?: Partial<StatisticalOptions>
}

/**
 * Shell-safe charset for values restored into bash commands: characters that stay inert inside an
 * ordinary unquoted bash word. `@ : , % ~ + / = . _ -` need no quoting (`@` only counts after `$`,
 * `%` and `:` only inside expansions), so host and user values such as `user@host` stay usable.
 * Quoting, expansion, globbing and command separators stay out.
 */
export const SHELL_SAFE = /^[A-Za-z0-9+\/:,@%\-._=~]+$/

/** Complete handle: `[::redaction__<16+ lower hex>]`. */
export const HANDLE_PATTERN = /\[::redaction__([0-9a-f]{16,})\]/g
