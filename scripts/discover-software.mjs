#!/usr/bin/env node
// Mechanically extract software inventory from ops/lilab-ops repositories and report
// items not covered by rules/redaction-rules.yaml (software[].evidence and noSecrets).
// Safety: never reads creds/, never reads *.sops.*, never executes sops/ansible-vault,
// and never prints file contents—only names and paths.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parse as parseYaml } from 'yaml';

const SKIP_DIRS = new Set(['.git', 'node_modules', 'creds', '.venv', 'dist', '.work']);

// Standard OS plumbing binaries in systemd ExecStart that are not application software.
const OS_PLUMBING_BINS = new Set(['mkdir', 'sleep', 'systemctl', 'systemd-tmpfiles', 'systemd-socket-proxyd', 'amixer']);

function normalizeToken(value) {
  return value
    .toLowerCase()
    .replace(/\.py$|\.mjs$|\.cjs$|\.js$|\.sh$/i, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function walkStructuralFiles(rootDir) {
  const results = [];
  if (!existsSync(rootDir)) return results;

  function visit(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(fullPath);
      } else if (entry.isFile()) {
        if (entry.name.includes('.sops.')) continue;
        results.push(fullPath);
      }
    }
  }

  visit(rootDir);
  return results.sort();
}

function joinSystemdContinuations(text) {
  const rawLines = text.split(/\r?\n/);
  const joined = [];
  let buf = '';
  for (const line of rawLines) {
    if (buf) {
      buf += ' ' + line.trimStart();
    } else {
      buf = line;
    }
    if (buf.endsWith('\\')) {
      buf = buf.slice(0, -1);
    } else {
      joined.push(buf);
      buf = '';
    }
  }
  if (buf) joined.push(buf);
  return joined;
}

function extractImageSoftwareName(rawImage) {
  const trimmed = rawImage.trim().replace(/^["']|["']$/g, '');
  if (!trimmed) return null;

  // Handle Ansible/Jinja template variable expressions such as {{ siyuan_image }}
  // or {{ expr | default(firecrawl_api_image) }}.
  if (trimmed.includes('{{')) {
    const defaultMatch = trimmed.match(/default\(\s*([A-Za-z0-9_]+)/);
    const varMatch = defaultMatch ?? trimmed.match(/\{\{\s*([A-Za-z0-9_]+)/);
    if (!varMatch) return null;
    const varName = varMatch[1].replace(/_image$/i, '');
    return normalizeToken(varName);
  }

  // Strip @sha256:... digest and :tag suffix.
  const withoutDigest = trimmed.split('@')[0];
  const lastSlash = withoutDigest.lastIndexOf('/');
  const afterSlash = lastSlash === -1 ? withoutDigest : withoutDigest.slice(lastSlash + 1);
  const imageBase = afterSlash.split(':')[0];

  // For generic image names like `server` in `vaultwarden/server`, prefer the org/repo name.
  if ((imageBase === 'server' || imageBase === 'app' || imageBase === 'api') && lastSlash !== -1) {
    const prefix = withoutDigest.slice(0, lastSlash);
    const parent = prefix.slice(prefix.lastIndexOf('/') + 1);
    if (parent) return normalizeToken(parent);
  }
  return normalizeToken(imageBase);
}

function extractExecStartSoftwareName(rawExec) {
  // Strip systemd command prefixes (-, @, +, !, !!, :).
  const cleaned = rawExec.trim().replace(/^[-@+!:]+/, '').trim();
  if (!cleaned) return null;

  const tokens = cleaned.split(/\s+/);
  let binToken = tokens[0];
  if (!binToken) return null;

  // Handle Jinja template binary path like {{ mihomo_binary_path }}.
  if (binToken.startsWith('{{')) {
    const m = cleaned.match(/\{\{\s*([A-Za-z0-9_]+)/);
    if (!m) return null;
    const stem = m[1].replace(/_(binary_path|binary|script_path|root)$/i, '');
    return normalizeToken(stem);
  }

  let binName = basename(binToken);
  // If `env` or `flock` wraps the real command, advance to the command token.
  if (binName === 'env' || binName === 'flock') {
    const next = tokens.slice(1).find((t) => !t.startsWith('-') && !t.startsWith('/run/') && !t.includes('='));
    if (next) {
      if (next.startsWith('{{')) {
        const m = next.match(/\{\{\s*([A-Za-z0-9_]+)/);
        return m ? normalizeToken(m[1].replace(/_(binary_path|binary|script_path|root)$/i, '')) : null;
      }
      binToken = next;
      binName = basename(next);
    }
  }

  // If the executable is an interpreter (python/node/sh), extract the target script name.
  if (/^(?:python[0-9.]*|node|bash|sh)$/i.test(binName)) {
    const scriptTok = tokens.slice(1).find((t) => !t.startsWith('-') && (t.includes('/') || /\.(?:py|mjs|cjs|js|sh)$/i.test(t)));
    if (scriptTok) {
      const scriptBase = basename(scriptTok);
      // For generic entrypoints (main.js, server.py, log.sh, collector.py, etc.),
      // prefer the parent application directory when meaningful.
      if (/^(?:main|index|server|app|run|start|serve|collector|log(?:_arp|_rotate)?)\./i.test(scriptBase)) {
        const dirBase = basename(dirname(scriptTok));
        if (dirBase && !['dist', 'web', 'bin', 'sbin', 'lib'].includes(dirBase)) {
          return normalizeToken(dirBase);
        }
      }
      return normalizeToken(scriptBase);
    }
  }

  if (/^(?:main|index|server|app|run|start|serve|collector|log(?:_arp|_rotate)?)\.(?:sh|py|mjs|js)$/i.test(binName)) {
    const dirBase = basename(dirname(binToken));
    if (dirBase && !['dist', 'web', 'bin', 'sbin', 'lib'].includes(dirBase)) {
      return normalizeToken(dirBase);
    }
  }
  const normalized = normalizeToken(binName);
  if (OS_PLUMBING_BINS.has(normalized)) return null;
  return normalized;
}

/**
 * Extract software items from a single repository directory.
 * `baseRoot` is the parent directory used to compute relative `evidence` paths, so evidence reads `<repo directory name>/<path>`.
 */
export function extractRepoInventory(repoDir, baseRoot = dirname(repoDir)) {
  const items = [];
  const seenRoles = new Set();

  if (!existsSync(repoDir)) return items;

  // 1. Ansible role directories (<repo>/ansible/roles/<name> or <repo>/roles/<name>).
  for (const rolesSubdir of ['ansible/roles', 'roles']) {
    const rolesPath = join(repoDir, rolesSubdir);
    if (!existsSync(rolesPath)) continue;
    for (const entry of readdirSync(rolesPath, { withFileTypes: true })) {
      if (!entry.isDirectory() || SKIP_DIRS.has(entry.name)) continue;
      const roleDir = join(rolesPath, entry.name);
      const rel = relative(baseRoot, roleDir).replaceAll('\\', '/');
      if (!seenRoles.has(rel)) {
        seenRoles.add(rel);
        items.push({
          kind: 'ansible-role',
          name: normalizeToken(entry.name),
          rawName: entry.name,
          location: rel,
        });
      }
    }
  }

  // Walk safe structural files for Quadlet/Compose, systemd units, and Terraform.
  const files = walkStructuralFiles(repoDir);
  for (const filePath of files) {
    const rel = relative(baseRoot, filePath).replaceAll('\\', '/');

    // 2. Quadlet / Compose / Container Image= or image:
    if (/\.(?:container|kube)(?:\.j2)?$/i.test(filePath) || /(?:docker-)?compose[^/]*\.ya?ml(?:\.j2)?$/i.test(filePath)) {
      const content = readFileSync(filePath, 'utf8');
      for (const line of content.split(/\r?\n/)) {
        const m = line.match(/^\s*(?:Image\s*=\s*|image:\s*)(.+)$/i);
        if (!m) continue;
        const name = extractImageSoftwareName(m[1]);
        if (name) {
          items.push({
            kind: 'container-image',
            name,
            location: rel,
          });
        }
      }
      continue;
    }

    // 3. Systemd unit ExecStart=
    if (/\.service(?:\.j2)?$/i.test(filePath)) {
      const content = readFileSync(filePath, 'utf8');
      for (const line of joinSystemdContinuations(content)) {
        const m = line.match(/^\s*ExecStart\s*=\s*(.+)$/);
        if (!m) continue;
        const name = extractExecStartSoftwareName(m[1]);
        if (name) {
          items.push({
            kind: 'systemd-exec',
            name,
            location: rel,
          });
        }
      }
      continue;
    }

    // 4. Terraform required_providers
    if (/\.tf$/i.test(filePath)) {
      const content = readFileSync(filePath, 'utf8');
      const blockMatch = content.match(/required_providers\s*\{([\s\S]*?)\n\s*\}/);
      if (blockMatch) {
        for (const pm of blockMatch[1].matchAll(/^\s*([A-Za-z0-9_-]+)\s*=\s*\{[^}]*source\s*=\s*"([^"]+)"/gm)) {
          items.push({
            kind: 'terraform-provider',
            name: normalizeToken(pm[1]),
            providerSource: pm[2],
            location: rel,
          });
        }
      }
    }
  }

  return items;
}

/**
 * Compare extracted inventory items against RuleFile (software[].id and noSecrets[].software)
 * and an evidence map (software id -> `<repo directory name>/<path>` entries), which lives
 * outside the repository because it describes private deployments.
 * Returns only uncovered items.
 */
export function findUncoveredSoftware(items, ruleFile, evidence = {}) {
  const softwareIds = new Set();
  const evidencePaths = [];

  for (const sw of ruleFile.software ?? []) {
    softwareIds.add(normalizeToken(sw.id));
  }
  for (const paths of Object.values(evidence)) {
    for (const ev of paths ?? []) {
      evidencePaths.push(ev.replaceAll('\\', '/').replace(/\/+$/, ''));
    }
  }

  const noSecretNames = new Set();
  for (const ns of ruleFile.noSecrets ?? []) {
    noSecretNames.add(normalizeToken(ns.software));
  }

  const uncovered = [];
  for (const item of items) {
    if (isItemCovered(item, softwareIds, evidencePaths, noSecretNames)) continue;
    uncovered.push(item);
  }
  return uncovered;
}

function isItemCovered(item, softwareIds, evidencePaths, noSecretNames) {
  const normName = normalizeToken(item.name);
  if (noSecretNames.has(normName)) return true;

  if (item.kind === 'ansible-role') {
    // Covered if the role directory (or any file inside it) is listed as evidence,
    // or if the role name matches a known software id / noSecrets entry.
    if (evidencePaths.some((ev) => ev === item.location || ev.startsWith(item.location + '/'))) {
      return true;
    }
    return softwareIds.has(normName);
  }

  if (item.kind === 'terraform-provider') {
    // Covered if this exact .tf file (or its provider subdir) is evidence AND/OR provider name matches a rule id.
    if (softwareIds.has(normName)) return true;
    return evidencePaths.some((ev) => ev === item.location || (ev.split('/').length >= 3 && item.location.startsWith(ev + '/')));
  }

  // container-image and systemd-exec:
  // Covered if the exact unit/container file is listed in evidence, OR the extracted software name matches a rule id.
  if (evidencePaths.includes(item.location)) return true;
  if (softwareIds.has(normName)) return true;

  // Also allow matching sub-image names like `firecrawl-postgres` -> `postgres` or `firecrawl-camoufox` -> `camoufox`.
  for (const id of softwareIds) {
    if (normName.endsWith('-' + id) || normName === id) return true;
  }
  for (const ns of noSecretNames) {
    if (normName.endsWith('-' + ns) || normName === ns) return true;
  }
  return false;
}

function main() {
  const args = process.argv.slice(2);
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const projectRoot = resolve(scriptDir, '..');
  let rulesPath = resolve(projectRoot, 'rules', 'redaction-rules.yaml');
  let evidencePath;
  const repos = [];

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--rules' && args[i + 1]) {
      rulesPath = resolve(args[++i]);
    } else if (args[i] === '--evidence' && args[i + 1]) {
      evidencePath = resolve(args[++i]);
    } else {
      repos.push(resolve(args[i]));
    }
  }

  if (repos.length === 0) {
    console.error('usage: discover-software.mjs [--rules <file>] [--evidence <file>] <repo-dir>...');
    process.exit(2);
  }

  const ruleFile = parseYaml(readFileSync(rulesPath, 'utf8'));
  const allItems = [];
  for (const repo of repos) {
    if (!statSync(repo).isDirectory()) throw new Error(`not a directory: ${repo}`);
    // Evidence paths are `<repo directory name>/<path inside the repo>`.
    allItems.push(...extractRepoInventory(repo, dirname(repo)));
  }

  const evidence = evidencePath === undefined ? {} : parseYaml(readFileSync(evidencePath, 'utf8'));
  const uncovered = findUncoveredSoftware(allItems, ruleFile, evidence);
  if (uncovered.length === 0) {
    console.log('No uncovered software discovered.');
    return;
  }

  console.log(`Uncovered software items (${uncovered.length}):`);
  for (const item of uncovered) {
    console.log(`- [${item.kind}] ${item.name} (${item.location})`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}
