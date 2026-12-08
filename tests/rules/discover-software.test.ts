import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { extractRepoInventory, findUncoveredSoftware } from '../../scripts/discover-software.mjs';

function withTempWorkspace(fn) {
  const root = mkdtempSync(join(tmpdir(), 'discover-test-'));
  try {
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe('discover-software extraction and comparison', () => {
  it('extracts ansible roles, container images, systemd ExecStart, and terraform providers while skipping creds and sops files', () => {
    withTempWorkspace((root) => {
      const repo = join(root, 'sample-ops');
      // 1. Ansible roles (one researched, one new)
      mkdirSync(join(repo, 'ansible', 'roles', 'alpha_app', 'templates'), { recursive: true });
      mkdirSync(join(repo, 'ansible', 'roles', 'beta_app', 'files'), { recursive: true });

      // 2. Quadlet & compose images (including Jinja template and digest/tag)
      writeFileSync(
        join(repo, 'ansible', 'roles', 'alpha_app', 'templates', 'alpha.container.j2'),
        '[Container]\nImage={{ alpha_db_image }}\n',
      );
      writeFileSync(
        join(repo, 'ansible', 'roles', 'beta_app', 'files', 'docker-compose.yml'),
        'services:\n  cache:\n    image: docker.io/library/valkey:8.0@sha256:abcdef\n',
      );

      // 3. Systemd ExecStart with line continuation, prefix, and interpreter script
      writeFileSync(
        join(repo, 'ansible', 'roles', 'beta_app', 'files', 'worker.service'),
        '[Service]\nExecStartPre=/usr/bin/mkdir -p /run/beta\nExecStart=-/usr/bin/python3 -u \\\n  /opt/beta/worker_daemon.py --port 8080\n',
      );

      // 4. Terraform required_providers
      mkdirSync(join(repo, 'terraform', 'mycloud'), { recursive: true });
      writeFileSync(
        join(repo, 'terraform', 'mycloud', 'versions.tf'),
        'terraform {\n  required_providers {\n    mycloud = {\n      source = "example/mycloud"\n    }\n  }\n}\n',
      );

      // 5. Sensitive dirs and sops files MUST be ignored completely
      mkdirSync(join(repo, 'creds'), { recursive: true });
      writeFileSync(
        join(repo, 'creds', 'leak.service'),
        '[Service]\nExecStart=/usr/local/bin/secret-tool-should-never-appear\n',
      );
      mkdirSync(join(repo, 'ansible', 'roles', 'alpha_app', 'files'), { recursive: true });
      writeFileSync(
        join(repo, 'ansible', 'roles', 'alpha_app', 'files', 'docker-compose.sops.yaml'),
        'services:\n  x:\n    image: docker.io/should/not-scan:latest\n',
      );

      const items = extractRepoInventory(repo, root);

      assert.equal(
        items.some((i) => i.location.includes('creds/') || i.location.includes('.sops.')),
        false,
        'must never walk creds/ or *.sops.* files',
      );

      assert.equal(items.some((i) => i.kind === 'ansible-role' && i.name === 'alpha-app'), true);
      assert.equal(items.some((i) => i.kind === 'ansible-role' && i.name === 'beta-app'), true);
      assert.equal(items.some((i) => i.kind === 'container-image' && i.name === 'alpha-db'), true);
      assert.equal(items.some((i) => i.kind === 'container-image' && i.name === 'valkey'), true);
      assert.equal(items.some((i) => i.kind === 'systemd-exec' && i.name === 'worker-daemon'), true);
      assert.equal(items.some((i) => i.kind === 'terraform-provider' && i.name === 'mycloud'), true);
    });
  });

  it('reports only uncovered items and catches a new container inside an already covered role', () => {
    withTempWorkspace((root) => {
      const repo = join(root, 'sample-ops');
      mkdirSync(join(repo, 'ansible', 'roles', 'existing_role', 'templates'), { recursive: true });
      writeFileSync(
        join(repo, 'ansible', 'roles', 'existing_role', 'templates', 'known.container.j2'),
        '[Container]\nImage=ghcr.io/org/known-app:v1\n',
      );
      writeFileSync(
        join(repo, 'ansible', 'roles', 'existing_role', 'templates', 'new-sidecar.container.j2'),
        '[Container]\nImage=docker.io/org/new-sidecar:latest\n',
      );
      mkdirSync(join(repo, 'ansible', 'roles', 'ignored_role'), { recursive: true });

      const items = extractRepoInventory(repo, root);
      const syntheticRules = {
        software: [{ id: 'known-app' }],
        noSecrets: [
          { software: 'ignored_role', reason: 'synthetic no-secret role' },
        ],
      };
      const evidence = { 'known-app': ['sample-ops/ansible/roles/existing_role'] };

      const uncovered = findUncoveredSoftware(items, syntheticRules, evidence);
      assert.equal(uncovered.length, 1);
      assert.equal(uncovered[0].kind, 'container-image');
      assert.equal(uncovered[0].name, 'new-sidecar');
      assert.equal(
        uncovered[0].location,
        'sample-ops/ansible/roles/existing_role/templates/new-sidecar.container.j2',
      );
    });
  });
});
