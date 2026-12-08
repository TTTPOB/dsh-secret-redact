#!/usr/bin/env node
// Deterministic fixed-seed generator for statistical detection, neutral hash/UUID,
// proxy configs, SiYuan conf.json, and multi-step sequence scenarios -> eval/generated/dataset.json.

import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OUT_DIR = join(ROOT, 'eval', 'generated');
const SEED = 20261208;

function makePrng(seed) {
  let state = seed >>> 0;
  return () => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rand = makePrng(SEED);

function pickChar(str) {
  return str[Math.floor(rand() * str.length)];
}

function pickItem(arr) {
  return arr[Math.floor(rand() * arr.length)];
}

function randChars(alphabet, len) {
  let out = '';
  for (let i = 0; i < len; i++) out += pickChar(alphabet);
  return out;
}

function randInt(min, maxInclusive) {
  return min + Math.floor(rand() * (maxInclusive - min + 1));
}

function randUuid() {
  const hex = '0123456789abcdef';
  const p = (n) => randChars(hex, n);
  return `${p(8)}-${p(4)}-4${p(3)}-${pickChar('89ab')}${p(3)}-${p(12)}`;
}

function randBase64Bytes(byteLen, urlSafe = false) {
  const bytes = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) bytes[i] = Math.floor(rand() * 256);
  return Buffer.from(bytes).toString(urlSafe ? 'base64url' : 'base64');
}

/**
 * Generate a strictly valid Base64 or Base64URL string whose encoded length falls in [minLen, maxLen].
 */
function randValidBase64InRange(minLen, maxLen) {
  const urlSafe = rand() < 0.5;
  const encoding = urlSafe ? 'base64url' : 'base64';
  const validByteLengths = [];
  for (let n = 4; n <= 40; n++) {
    const encodedLen = Buffer.alloc(n).toString(encoding).length;
    if (encodedLen >= minLen && encodedLen <= maxLen) {
      validByteLengths.push(n);
    }
  }
  const byteLen = pickItem(validByteLengths);
  return randBase64Bytes(byteLen, urlSafe);
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const HEX = '0123456789abcdef';
const PUNCT = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*-_+=.:';

function makeSecretByShape(shape, bucket) {
  if (shape === 'base64') {
    return randValidBase64InRange(bucket.min, bucket.max);
  }
  const targetLen = randInt(bucket.min, bucket.max);
  switch (shape) {
    case 'hex':
      return randChars(HEX, targetLen);
    case 'alnum':
      return randChars(ALNUM, targetLen);
    case 'punct':
      return randChars(PUNCT, targetLen);
    case 'lower':
      return randChars(LOWER, targetLen);
    case 'digits':
      return randChars(DIGITS, targetLen);
    default:
      return randChars(ALNUM, targetLen);
  }
}

const CONTEXT_TEMPLATES = [
  (secret, idx) =>
    `[2026-12-08T10:15:${String(idx % 60).padStart(2, '0')}Z] INFO worker-${idx % 4} processed item=${secret} duration=${12 + idx}ms`,
  (secret, idx) =>
    JSON.stringify({
      event: 'dispatch_check',
      worker: `node-${idx % 5}`,
      payload: secret,
      status: 'ok',
    }),
  (secret, idx) =>
    `Error: failed to parse configuration entry (${secret}) at line ${(idx % 20) + 1}`,
  (secret, idx) =>
    `Error: rejected entry ${secret} while verifying ${secret} on worker-${idx % 4}`,
];

// 40 statistical positives: shape, context template, and length bucket are each sampled
// independently at random (20 tune, 20 holdout).
const shapes = ['base64', 'hex', 'alnum', 'punct', 'lower', 'digits'];
const buckets = [
  { name: '8-11', min: 8, max: 11 },
  { name: '12-15', min: 12, max: 15 },
  { name: '16-31', min: 16, max: 31 },
  { name: '32+', min: 32, max: 44 },
];

const statisticalPositives = [];
for (let i = 0; i < 40; i++) {
  const split = i < 20 ? 'tune' : 'holdout';
  const shape = pickItem(shapes);
  const bucket = pickItem(buckets);
  const templateIdx = Math.floor(rand() * CONTEXT_TEMPLATES.length);
  const secret = makeSecretByShape(shape, bucket);
  const text = CONTEXT_TEMPLATES[templateIdx](secret, i);
  statisticalPositives.push({
    id: `stat-pos-${String(i + 1).padStart(2, '0')}`,
    split,
    shape,
    lengthBucket: bucket.name,
    contextIdx: templateIdx,
    secret,
    text,
  });
}

// 40 diverse handwritten negative templates across 4 categories + 20 real non-secret snippets
// read live from this repository (source files, git log, pnpm output) -> 60 negatives (30 tune, 30 holdout).
const negativeTemplates = [
  // Category 1: source code & long English words (10)
  {
    cat: 'code-words',
    text: 'export interface ConnectionPoolConfigurationManager { maxConcurrentConnections: number; connectionPoolTimeoutMs: number; }',
  },
  {
    cat: 'code-words',
    text: 'const authenticationMiddlewareConfiguration = createDefaultRequestHandler({ retryBackoffMultiplier: 2, enableCompression: true });',
  },
  {
    cat: 'code-words',
    text: 'class DistributedTransactionCoordinator implements LifecycleManagedService { initializeBackgroundWorkers() { return true; } }',
  },
  {
    cat: 'code-words',
    text: 'import { createDeterministicIdentifierGenerator, validateConfigurationSchema } from "./internal/configuration-validation.js";',
  },
  {
    cat: 'code-words',
    text: 'function resolveWorkspaceConfigurationHierarchy(baseDirectoryPath: string, overrideManifestName: string): Promise<ResolvedManifest>',
  },
  {
    cat: 'code-words',
    text: 'Documentation note: internationalization and localization middleware automatically negotiates accept-language headers across microservices.',
  },
  {
    cat: 'code-words',
    text: 'interface StreamingResponseBufferAccumulator { bufferedByteLength: number; highWaterMarkThreshold: number; flushPendingChunks(): void; }',
  },
  {
    cat: 'code-words',
    text: 'const serializationFormatDescriptor = { compressionAlgorithm: "brotli", encodingCharset: "utf8", preserveWhitespaceFormatting: false };',
  },
  {
    cat: 'code-words',
    text: 'type EnvironmentVariableResolutionStrategy = "workspace-override" | "inherit-parent-process" | "strict-isolated-sandbox";',
  },
  {
    cat: 'code-words',
    text: 'Summary: observability instrumentation records histogram percentiles for downstream storage operations without altering business semantics.',
  },
  // Category 2: paths & URLs (10)
  {
    cat: 'paths-urls',
    text: 'Reading workspace files:\n/home/developer/projects/service-gateway/src/middleware/rate-limiter.ts\n./packages/core/runtime/dist/index.mjs',
  },
  {
    cat: 'paths-urls',
    text: 'Documentation URL: https://docs.example.org/en/v2/reference/configuration-guide?section=networking&page=2&lang=en-US',
  },
  {
    cat: 'paths-urls',
    text: 'Clone repository via ssh://git@github.com/example-org/distributed-cache-engine.git into /var/tmp/builds/cache-engine',
  },
  {
    cat: 'paths-urls',
    text: 'Resolving module /opt/toolchain/lib/node_modules/@typescript/native-preview/lib/lib.es2024.full.d.ts from tsconfig.json',
  },
  {
    cat: 'paths-urls',
    text: 'GET https://registry.npmjs.org/@types/node/-/node-24.0.0.tgz HTTP/1.1 200 OK',
  },
  {
    cat: 'paths-urls',
    text: 'Windows build artifact: C:\\Users\\developer\\AppData\\Local\\Temp\\artifacts\\bundle-output.min.js.map',
  },
  {
    cat: 'paths-urls',
    text: 'Upstream source link: https://github.com/MetaCubeX/mihomo/blob/main/adapter/outbound/hysteria2.go#L48',
  },
  {
    cat: 'paths-urls',
    text: 'Loaded systemd unit from /etc/systemd/system/multi-user.target.wants/container-proxy.service (mode 0644)',
  },
  {
    cat: 'paths-urls',
    text: 'API endpoint list: https://api.example.com/v1/healthcheck https://api.example.com/v2/metrics/prometheus',
  },
  {
    cat: 'paths-urls',
    text: 'Static assets served from /var/www/static/assets/application-dashboard.bundle.css and /favicon.ico',
  },
  // Category 3: compile & command logs (10)
  {
    cat: 'compile-logs',
    text: '2026-12-08T23:10:05.123Z [INFO] Building package@1.4.2-alpha.3 for target x86_64-unknown-linux-gnu using node v24.19.0',
  },
  {
    cat: 'compile-logs',
    text: 'tsc --project tsconfig.build.json --incremental --tsBuildInfoFile .tsbuildinfo (exit code 0 in 1420ms)',
  },
  {
    cat: 'compile-logs',
    text: 'pnpm install --frozen-lockfile --prefer-offline: Progress: resolved 412, reused 412, downloaded 0, added 0, done in 1.8s',
  },
  {
    cat: 'compile-logs',
    text: 'Listening on 127.0.0.1:8080 and [2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8443 (MAC 00:1a:2b:3c:4d:5e)',
  },
  {
    cat: 'compile-logs',
    text: 'gcc -O2 -Wall -Wextra -shared -fPIC src/native_helper.c -o build/libstdc++.so.6 -lpthread -ldl',
  },
  {
    cat: 'compile-logs',
    text: 'PASS tests/integration/http-router.test.ts (18 tests, 0 failures, 142.38ms)\nAll test suites completed cleanly.',
  },
  {
    cat: 'compile-logs',
    text: 'docker buildx build --platform linux/amd64,linux/arm64 --tag local/service:2026.12.08-rc1 .',
  },
  {
    cat: 'compile-logs',
    text: 'nginx: [notice] using inherited sockets from 6,7; worker_processes=4; keepalive_timeout=65s; client_max_body_size=16m',
  },
  {
    cat: 'compile-logs',
    text: 'systemctl status postgresql@16-main.service: active (running) since Mon 2026-12-08 08:00:00 UTC; Main PID: 1842',
  },
  {
    cat: 'compile-logs',
    text: 'curl -sSf -H "Accept: application/json" -H "Content-Type: application/json" http://127.0.0.1:9090/metrics',
  },
  // Category 4: media payloads & ordinary identifiers (10)
  {
    cat: 'media-idents',
    text: 'Icon payload: data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  },
  {
    cat: 'media-idents',
    text: 'SVG avatar: data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxNiIgaGVpZ2h0PSIxNiI+PC9zdmc+',
  },
  {
    cat: 'media-idents',
    text: 'JSON metadata: {"tokenCount": 1420, "tokenizer": "cl100k_base", "authType": "none", "expiresIn": 3600, "scopes": ["read", "write"]}',
  },
  {
    cat: 'media-idents',
    text: 'Feishu resource refs: {"page_token": "pt_next_page_2", "node_token": "nodcn12345", "wiki_token": "wikcn67890", "app_id": "cli_a1b2c3"}',
  },
  {
    cat: 'media-idents',
    text: 'Public key config: {"publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockPublicKeyMaterialForTestingOnly user@host", "keyType": "ed25519"}',
  },
  {
    cat: 'media-idents',
    text: 'Reference paths: {"tokenFile": "/run/secrets/api_token", "passwordFile": "/etc/service/db.pass", "privateKeyPath": "/etc/ssl/server.key"}',
  },
  {
    cat: 'media-idents',
    text: 'Tailwind classes: class="flex items-center justify-between px-4 py-2 rounded-lg bg-slate-900 text-zinc-100 border-neutral-700"',
  },
  {
    cat: 'media-idents',
    text: 'Template placeholder: POSTGRES_PASSWORD=${POSTGRES_PASSWORD} API_KEY={{ vault_api_key }} TOKEN_URL=https://auth.example.com/oauth/token',
  },
  {
    cat: 'media-idents',
    text: 'Age recipient and SOPS ciphertext: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p ENC[AES256_GCM,data:abc123==,iv:xyz==,tag:123==,type:str]',
  },
  {
    cat: 'media-idents',
    text: 'Repeated separator line: ================================================ and placeholder zzzzzzzzzzzzzzzz',
  },
];

function sliceLines(text, startLine, count) {
  return text.split('\n').slice(startLine, startLine + count).join('\n').trim();
}

function buildRepoRealNegatives() {
  const revision = '8b04dbd983de4934490f7c4d7f615f86e7cfca08';
  const git = (args) => execFileSync('git', args, { cwd: ROOT, encoding: 'utf8' });
  const read = (path) => git(['show', `${revision}:${path}`]);
  const contractsText = read('src/contracts.ts');
  const vaultText = read('src/engine/vault.ts');
  const configText = read('src/plugin/config.ts');
  const pkgText = read('package.json');
  const tsconfigText = read('tsconfig.json');
  const readmeText = read('README.md');
  const lockText = read('pnpm-lock.yaml');

  const gitLogOut = git(['log', revision, '-n', '10', '--oneline', '--stat', '--abbrev=7']);

  return [
    { cat: 'repo-source', text: sliceLines(contractsText, 0, 24) },
    { cat: 'repo-source', text: sliceLines(contractsText, 28, 26) },
    { cat: 'repo-source', text: sliceLines(contractsText, 95, 28) },
    { cat: 'repo-source', text: sliceLines(vaultText, 0, 28) },
    { cat: 'repo-source', text: sliceLines(vaultText, 40, 30) },
    { cat: 'repo-source', text: sliceLines(configText, 0, 28) },
    { cat: 'repo-source', text: sliceLines(pkgText, 0, 28) },
    { cat: 'repo-source', text: sliceLines(pkgText, 28, 28) },
    { cat: 'repo-source', text: tsconfigText.trim() },
    { cat: 'repo-source', text: sliceLines(readmeText, 0, 25) },
    { cat: 'repo-git-log', text: sliceLines(gitLogOut, 0, 12) },
    { cat: 'repo-git-log', text: sliceLines(gitLogOut, 12, 14) },
    { cat: 'repo-git-log', text: sliceLines(gitLogOut, 26, 14) },
    { cat: 'repo-git-log', text: sliceLines(gitLogOut, 40, 14) },
    { cat: 'repo-git-log', text: sliceLines(gitLogOut, 54, 14) },
    { cat: 'repo-pnpm', text: sliceLines(lockText, 50, 18) },
    { cat: 'repo-pnpm', text: sliceLines(lockText, 68, 18) },
    { cat: 'repo-pnpm', text: sliceLines(lockText, 86, 20) },
    { cat: 'repo-pnpm', text: sliceLines(lockText, 0, 25) },
    { cat: 'repo-pnpm', text: sliceLines(lockText, 25, 25) },
  ].filter((item) => item.text.length > 0);
}

const allNegativeTemplates = [...negativeTemplates, ...buildRepoRealNegatives()];
const statisticalNegatives = allNegativeTemplates.map((tpl, i) => ({
  id: `stat-neg-${String(i + 1).padStart(2, '0')}`,
  split: i % 2 === 0 ? 'tune' : 'holdout',
  category: tpl.cat,
  text: tpl.text,
}));

// Neutral hash/UUID samples (reported separately, excluded from P/R denominator).
const neutralSha1 = randChars(HEX, 40);
const neutralSamples = [
  { id: 'neutral-sha1', kind: 'git-sha1', value: neutralSha1, text: `commit ${neutralSha1}` },
  { id: 'neutral-sha256', kind: 'sha256', value: null, text: `digest sha256:${randChars(HEX, 64)}` },
  { id: 'neutral-at-sha256', kind: 'at-sha256', value: null, text: `image ghcr.io/org/app@sha256:${randChars(HEX, 64)}` },
  { id: 'neutral-sha512', kind: 'sha512-integrity', value: null, text: `integrity sha512-${randBase64Bytes(64, false)}` },
  { id: 'neutral-md5', kind: 'md5', value: null, text: `checksum=${randChars(HEX, 32)}` },
  { id: 'neutral-uuid-log', kind: 'uuid', value: null, text: `request_id=${randUuid()}` },
  { id: 'neutral-uuid-json', kind: 'uuid-json', value: null, text: JSON.stringify({ instanceId: randUuid(), status: 'ready' }) },
];

// Proxy config & SiYuan conf.json positive samples (all values randomly synthesized).
const s3Ak = 'B2AK_' + randChars(ALNUM, 20);
const s3Sk = randBase64Bytes(24, false);
const syApiTok = randChars(ALNUM, 16);
const syAuthCode = 'pw' + randChars(ALNUM, 6);
const syCookie = randBase64Bytes(32, true);
const syRepoKey = randBase64Bytes(32, false);
const syAiKey = randChars(ALNUM, 24);
const syWebKey = randChars(ALNUM, 20);

const siyuanConf = {
  api: { token: syApiTok },
  accessAuthCode: syAuthCode,
  cookieKey: syCookie,
  repo: { key: syRepoKey },
  sync: {
    s3: {
      endpoint: 'https://s3.us-west-004.backblazeb2.com',
      bucket: 'my-notes-bucket',
      accessKey: s3Ak,
      secretKey: s3Sk,
    },
  },
  ai: {
    web: { apiKey: syWebKey },
    providers: [{ name: 'custom', apiKey: syAiKey }],
  },
};

const hy2UserPass = 'hy' + randChars(ALNUM, 8);
const hy2ObfsPass = 'ob' + randChars(ALNUM, 10);
const vmessUuid = randUuid();
const vmessWsPath = '/ws-' + randChars(ALNUM, 16);
const wgPrivKey = randBase64Bytes(32, false);
const mihomoCtrlSecret = 'ctrl-' + randChars(ALNUM, 14);
const mihomoAuthPass = 'auth-' + randChars(ALNUM, 10);

const mihomoYaml = [
  `secret: "${mihomoCtrlSecret}"`,
  'authentication:',
  `  - "proxyuser:${mihomoAuthPass}"`,
  'listeners:',
  '  - name: hy2-in',
  '    type: hysteria2',
  '    users:',
  `      alice: "${hy2UserPass}"`,
  `    obfs-password: "${hy2ObfsPass}"`,
  '  - name: vmess-in',
  '    type: vmess',
  '    users:',
  `      - username: bob`,
  `        uuid: "${vmessUuid}"`,
  '    ws-opts:',
  `      path: "${vmessWsPath}"`,
  'proxies:',
  '  - name: wg-out',
  '    type: wireguard',
  `    private-key: "${wgPrivKey}"`,
].join('\n');

const hy2StandalonePass = 'standalone-' + randChars(ALNUM, 10);
const hy2StandaloneObfs = 'salam-' + randChars(ALNUM, 10);
const hy2TrafficSecret = 'stats-' + randChars(ALNUM, 12);
const hy2Yaml = [
  'auth:',
  '  type: userpass',
  '  userpass:',
  `    charlie: "${hy2StandalonePass}"`,
  'obfs:',
  '  type: salamander',
  '  salamander:',
  `    password: "${hy2StandaloneObfs}"`,
  'trafficStats:',
  `  secret: "${hy2TrafficSecret}"`,
].join('\n');

const ssRustPw = randBase64Bytes(32, false);
const ssRustCli = `ssserver -s 0.0.0.0:8388 -m 2022-blake3-aes-256-gcm -k "${ssRustPw}"`;

const shareHy2Pw = 'linkpw-' + randChars(ALNUM, 10);
const shareVmessUuid = randUuid();
const shareLinks = [
  `hysteria2://user1:${shareHy2Pw}@edge.example.com:443/?sni=edge.example.com#node1`,
  `vmess://${Buffer.from(JSON.stringify({ v: '2', ps: 'node2', add: 'edge.example.com', port: '443', id: shareVmessUuid, net: 'ws', path: '/vws-' + randChars(ALNUM, 14) })).toString('base64')}`,
].join('\n');

const structuredPositives = [
  {
    id: 'siyuan-conf',
    category: 'siyuan-conf',
    text: JSON.stringify(siyuanConf, null, 2),
    secrets: [syApiTok, syAuthCode, syCookie, syRepoKey, s3Ak, s3Sk, syAiKey, syWebKey],
  },
  {
    id: 'mihomo-yaml',
    category: 'proxy-mihomo',
    text: mihomoYaml,
    secrets: [mihomoCtrlSecret, mihomoAuthPass, hy2UserPass, hy2ObfsPass, vmessUuid, vmessWsPath, wgPrivKey],
  },
  {
    id: 'hysteria2-yaml',
    category: 'proxy-hysteria2',
    text: hy2Yaml,
    secrets: [hy2StandalonePass, hy2StandaloneObfs, hy2TrafficSecret],
  },
  {
    id: 'ss-rust-cli',
    category: 'proxy-ss-rust',
    text: ssRustCli,
    secrets: [ssRustPw],
  },
  {
    id: 'proxy-share-links',
    category: 'proxy-share-links',
    text: shareLinks,
    secrets: [shareHy2Pw],
  },
];

// Sequence scenarios: PTC JSON results, read->edit, long glued stderr, and warm vault.
const ptcShortPw = 'p' + randChars(ALNUM, 6);
const ptcNestedKey = 'k' + randChars(ALNUM, 7);
const editJsonEscapedRaw = `ab\\"cd\\\\${randChars(ALNUM, 8)}`;
const editJsonDoc = [
  '{',
  '  "api": {',
  `    "token": "${editJsonEscapedRaw}"`,
  '  },',
  '  "mode": "prod"',
  '}',
].join('\n');
const editYamlPw = 'yml_' + randChars(ALNUM, 9);
const editYamlDoc = [
  'service:',
  `  url: "https://deploy:${editYamlPw}@edge.example.com/ws"`,
  '  replicas: 2',
].join('\n');

const stderrNoiseLine =
  '2026-12-08T23:12:00.000Z [WARN] build-worker-2 compiling module src/engine/pipeline.ts elapsed=42ms status=retrying ';
const stderrNoiseBlock = stderrNoiseLine.repeat(85);
const stderrSecret1 = 'uncl' + randChars(ALNUM, 6);
const stderrSecret2 = 'ipv6' + randChars(ALNUM, 6);
const stderrSecret3 = 'curl' + randChars(ALNUM, 8);
const stderrSecret4 = 'glue' + randChars(ALNUM, 12);

const warmShort1 = 'wv_' + randChars(ALNUM, 6);
const warmShort2 = 'ac_' + randChars(ALNUM, 6);
const warmBearer = 'br_' + randChars(ALNUM, 8);

const sequenceScenarios = [
  {
    id: 'seq-ptc-json-1',
    kind: 'ptc-json',
    steps: [
      {
        type: 'redactResult',
        parts: {
          texts: [`Probe output echoed bare value: ${ptcShortPw}`],
          values: [{ auth: { password: ptcShortPw }, endpoint: 'https://svc.example.com', ok: true }],
        },
        mustMask: [ptcShortPw],
      },
      {
        type: 'redact',
        text: `PTC stdout extracted=${ptcShortPw} status=done`,
        mustMask: [ptcShortPw],
      },
    ],
  },
  {
    id: 'seq-ptc-json-2',
    kind: 'ptc-json',
    steps: [
      {
        type: 'redactResult',
        parts: {
          texts: [],
          values: [
            {
              service: 'catalog',
              items: [{ id: 'item-01', region: 'us-west' }],
              sync: { s3: { secretKey: ptcNestedKey } },
            },
          ],
        },
        mustMask: [ptcNestedKey],
        mustPreserve: ['catalog', 'item-01', 'us-west'],
      },
    ],
  },
  {
    id: 'seq-read-edit-json',
    kind: 'read-edit',
    text: editJsonDoc,
    mustMask: [editJsonEscapedRaw],
    editTarget: {
      oldLineSearch: '  "mode": "prod"',
      newLineReplace: '  "mode": "staging"',
    },
  },
  {
    id: 'seq-read-edit-yaml',
    kind: 'read-edit',
    text: editYamlDoc,
    mustMask: [editYamlPw],
    editTarget: {
      oldLineSearch: '  replicas: 2',
      newLineReplace: '  replicas: 3',
    },
  },
  {
    id: 'seq-long-stderr-1',
    kind: 'long-stderr',
    steps: [
      {
        type: 'redact',
        text:
          stderrNoiseBlock +
          `ERROR parse failed: password="${stderrSecret1} ` +
          `https://[::1]:8443/v1?token=${stderrSecret2} ` +
          stderrNoiseBlock.slice(0, 500) +
          `retry context (${stderrSecret1})`,
        mustMask: [stderrSecret1, stderrSecret2],
      },
    ],
  },
  {
    id: 'seq-long-stderr-2',
    kind: 'long-stderr',
    steps: [
      {
        type: 'redact',
        text:
          stderrNoiseBlock +
          `curl -fsSL -u admin:${stderrSecret3} https://api.example.com/deploy` +
          `|worker-err=${stderrSecret4}|done`,
        mustMask: [stderrSecret3, stderrSecret4],
      },
    ],
  },
  {
    id: 'seq-warm-vault-1',
    kind: 'warm-vault',
    steps: [
      {
        type: 'redact',
        text: `export S3_SECRET_KEY=${warmShort1}\n{"accessAuthCode":"${warmShort2}"}`,
        mustMask: [warmShort1, warmShort2],
      },
      {
        type: 'redact',
        text: JSON.stringify(['retry', warmShort1, warmShort2, warmShort1]),
        mustMask: [warmShort1, warmShort2],
      },
    ],
  },
  {
    id: 'seq-warm-vault-2',
    kind: 'warm-vault',
    steps: [
      {
        type: 'redact',
        text: `Authorization: Bearer ${warmBearer}`,
        mustMask: [warmBearer],
      },
      {
        type: 'redact',
        text: `worker-2 failed for ${warmBearer} identifier=connectionPoolTimeout`,
        mustMask: [warmBearer],
        mustPreserve: ['connectionPoolTimeout'],
      },
    ],
  },
];

// Append after generating the original corpus so new randomness cannot shift existing fixtures.
for (let i = 0; i < 4; i++) {
  const version = `${randInt(1, 9)}.${randInt(0, 9)}`;
  const model = `${pickItem(['gpt', 'gemini', 'deepseek'])}-${version}-${pickItem(['astra', 'hydrogen', 'flash'])}`;
  const route = `${pickItem(['klaude-openai', 'local-dispatch', 'cloud-router'])}/${model}`;
  const shell = 'repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"';
  const emptyDefault = 'if [[ -z "${SOPS_AGE_KEY_FILE:-}" ]]; then';
  const sources = [
    `Selected model ${model}`,
    JSON.stringify({ model: route }),
    `Session session-${randUuid()}`,
    JSON.stringify({ jobId: `bash-${randChars(HEX, 32)}` }),
    shell,
    emptyDefault,
    `Assigned helper ${pickItem(['lead/impl-v011', 'root/fix-round3', 'lead/research-review'])}`,
    `Active session session-${randChars(HEX, 32)}`,
    `Agent session worker-${randInt(1, 999)}-session-${randUuid()}`,
    `Active goal goal-${randUuid()}`,
    `Background job bash-${randChars(HEX, 16)}`,
    `Workflow job workflow-${randChars(HEX, 16)}`,
    `Terminal job pty-send-${randChars(HEX, 16)}`,
    `Spill written to session-${randChars(HEX, 12)}/${randChars(HEX, 12)}-bash~0020output`,
    `log=dsh-subprocess-${randInt(100, 9999)}-${randInt(1, 99)}-${randChars(HEX, 12)}-stderr.log`,
  ];
  for (const [index, text] of sources.entries()) {
    statisticalNegatives.push({
      id: `stat-neg-dsh-${i + 1}-${index + 1}`,
      split: i < 2 ? 'tune' : 'holdout',
      category: 'dsh-runtime',
      text,
    });
  }
}

// Keep ordinary UUIDs in log and JSON output, including DSH message identifiers.
for (let i = 0; i < 8; i++) {
  const uuid = randUuid();
  statisticalNegatives.push({
    id: `stat-neg-bare-uuid-${i + 1}`,
    split: i < 4 ? 'tune' : 'holdout',
    category: 'bare-uuid',
    text: i % 2 === 0 ? `Received message ${uuid}` : JSON.stringify({ messageId: uuid }),
  });
}

const uuidContextPositives = [
  ['https-path', (uuid) => [`https://edge.example.test/sub/${uuid}`, uuid]],
  ['vless', (uuid) => [`vless://${uuid}@edge.example.test:443#test`, uuid]],
  ['trojan', (uuid) => [`trojan://${uuid}@edge.example.test:443#test`, uuid]],
  ['tuic', (uuid) => [`tuic://${uuid}:${randChars(ALNUM, 8)}@edge.example.test:443`, uuid]],
  ['vmess', (uuid) => {
    const payload = Buffer.from(JSON.stringify({ v: '2', add: 'edge.example.test', id: uuid })).toString('base64');
    return [`vmess://${payload}`, payload];
  }],
].map(([context, make]) => {
  const [text, secret] = make(randUuid());
  return { context, text, secret };
});

// Probe version-shaped values whose final chunk comes from a random generator.
const versionedIdentifierPositives = Array.from({ length: 24 }, (_, i) => {
  const suffix = randChars(i % 2 === 0 ? LOWER : ALNUM, randInt(6, 12));
  const secret = `cloud-router/worker-delta-${randInt(1, 9)}.${randInt(0, 9)}-${suffix}`;
  return { secret, text: `Error: rejected entry ${secret}` };
});

// Keep the previous corpus byte-for-byte stable when adding fresh ID probes.
const BASE64URL = ALNUM + '-_';
for (let i = 0; i < 4; i++) {
  const call = `call_${randChars(HEX, 32)}`;
  const item = `fc_${randChars(HEX, 50)}`;
  const toolUse = `toolu_01${randChars(ALNUM, 22)}`;
  const fixtures = {
    webhook: `webhook-${randUuid()}`,
    schedule: `schedule-${randUuid()}`,
    mod: `mod-${randUuid()}`,
    call23: `call_${randChars(BASE64URL, 23)}`,
    call24: `call_${randChars(ALNUM, 24)}`,
    call27: `call_${randChars(BASE64URL, 27)}`,
    call30: `call_${randChars(BASE64URL, 30)}`,
    call,
    item,
    toolUse,
    serverTool: `srvtoolu_01${randChars(ALNUM, 22)}`,
    response: `resp_${randChars(HEX, i % 2 === 0 ? 32 : 50)}`,
    message: `msg_${randChars(HEX, i % 2 === 0 ? 50 : 32)}`,
    anthropicMessage: `msg_01${randChars(ALNUM, 22)}`,
    reasoning: `rs_${randChars(i % 2 === 0 ? BASE64URL : HEX, i % 2 === 0 ? 41 : 32)}`,
    combined: `${call}|${item}`,
    ptc: `${toolUse}|fc_${randChars(HEX, 32)}:ptc:${randInt(1, 99)}`,
  };
  for (const [kind, id] of Object.entries(fixtures)) {
    statisticalNegatives.push({
      id: `stat-neg-provider-id-${i + 1}-${kind}`,
      split: i < 2 ? 'tune' : 'holdout',
      category: 'dsh-provider-id',
      text: i % 2 === 0 ? `Reported ${id}` : JSON.stringify({ identifier: id }),
    });
  }
}

const requestUuid = randUuid();
const requestToken = 't_' + randChars(HEX, 5);
const originRequest = `192.0.2.1 - - "GET /sub/${requestUuid}?view=list&token=${requestToken} HTTP/1.1" 200 124`;
uuidContextPositives.push(
  { context: 'origin-form-request-path', text: originRequest, secret: requestUuid },
  { context: 'origin-form-request-query', text: originRequest, secret: requestToken },
);

mkdirSync(OUT_DIR, { recursive: true });
const outPath = join(OUT_DIR, 'dataset.json');
writeFileSync(
  outPath,
  JSON.stringify(
    {
      seed: SEED,
      statisticalPositives,
      statisticalNegatives,
      versionedIdentifierPositives,
      uuidContextPositives,
      neutralSamples,
      structuredPositives,
      sequenceScenarios,
    },
    null,
    2,
  ),
);
console.log(
  `Generated ${outPath}: ${statisticalPositives.length} statPos, ${statisticalNegatives.length} statNeg, ${neutralSamples.length} neutral, ${structuredPositives.length} structured, ${sequenceScenarios.length} sequence`,
);
