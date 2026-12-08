import { createHmac, randomBytes } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import type { Vault } from '../contracts.ts';

const INITIAL_ID_HEX_LEN = 16;

function allocateHandleId(
  value: string,
  hmacKey: Buffer,
  idToValue: Map<string, string>,
  valueToId: Map<string, string>,
): { id: string; inserted: boolean } {
  const existing = valueToId.get(value);
  if (existing !== undefined) {
    return { id: existing, inserted: false };
  }

  const digest = createHmac('sha256', hmacKey)
    .update(value, 'utf8')
    .digest('hex');

  let id: string | undefined;
  for (let len = INITIAL_ID_HEX_LEN; len <= digest.length; len++) {
    const candidate = digest.slice(0, len);
    if (!idToValue.has(candidate)) {
      id = candidate;
      break;
    }
  }

  if (id === undefined) {
    let counter = 0;
    while (true) {
      const candidate = digest + counter.toString(16);
      if (!idToValue.has(candidate)) {
        id = candidate;
        break;
      }
      counter++;
    }
  }

  idToValue.set(id, value);
  valueToId.set(value, id);
  return { id, inserted: true };
}

/**
 * In-memory vault backed by HMAC-SHA256 deterministic handles.
 * Collisions on the 16-hex prefix extend the ID length rather than overwriting.
 */
export function createMemoryVault(key?: Uint8Array): Vault {
  const hmacKey = key ? Buffer.from(key) : randomBytes(32);
  const idToValue = new Map<string, string>();
  const valueToId = new Map<string, string>();

  return {
    get(id: string): string | undefined {
      return idToValue.get(id);
    },
    put(value: string): string {
      return allocateHandleId(value, hmacKey, idToValue, valueToId).id;
    },
    values(): Iterable<string> {
      return valueToId.keys();
    },
  };
}

/**
 * Persistent file-backed vault storing `hmac.key` and `vault.jsonl` in `dir` with 0600 permissions.
 */
export function createFileVault(dir: string): Vault {
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  const keyPath = join(dir, 'hmac.key');
  const vaultPath = join(dir, 'vault.jsonl');

  let hmacKey: Buffer;
  if (existsSync(keyPath)) {
    hmacKey = readFileSync(keyPath);
    chmodSync(keyPath, 0o600);
  } else {
    hmacKey = randomBytes(32);
    writeFileSync(keyPath, hmacKey, { mode: 0o600 });
    chmodSync(keyPath, 0o600);
  }

  const idToValue = new Map<string, string>();
  const valueToId = new Map<string, string>();

  if (existsSync(vaultPath)) {
    chmodSync(vaultPath, 0o600);
    const content = readFileSync(vaultPath, 'utf8');
    for (const line of content.split('\n')) {
      if (!line) continue;
      const entry = JSON.parse(line) as { id: string; value: string };
      idToValue.set(entry.id, entry.value);
      valueToId.set(entry.value, entry.id);
    }
  } else {
    writeFileSync(vaultPath, '', { mode: 0o600 });
    chmodSync(vaultPath, 0o600);
  }

  return {
    get(id: string): string | undefined {
      return idToValue.get(id);
    },
    put(value: string): string {
      const { id, inserted } = allocateHandleId(value, hmacKey, idToValue, valueToId);
      if (inserted) {
        appendFileSync(vaultPath, JSON.stringify({ id, value }) + '\n', {
          mode: 0o600,
        });
      }
      return id;
    },
    values(): Iterable<string> {
      return valueToId.keys();
    },
  };
}
