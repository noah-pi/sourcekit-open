// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Vault index codec and fail-safe read/write: the sealed v2 format.
 *
 * Why sealed: the index lists every exhibit's media SHA-256, pHash, signer
 * fingerprint, capture time and hasLocation. In plaintext (v1) it sat in an
 * iCloud/iTunes-backed-up folder, where it is reachable by legal process
 * without Advanced Data Protection; with one leaked photo it proves which
 * phone took it. v2 seals it under the vault key, which is keychain
 * WHEN_UNLOCKED_THIS_DEVICE_ONLY, so a copy of the file alone says nothing.
 *
 * File layout (v2):
 *   [ 'SKVI' ][ 0x02 ][ 12-byte nonce ][ AES-256-GCM ciphertext ][ 16-byte tag ]
 * AAD = the 5 header bytes, so the format and version are authenticated: a
 * flipped version byte, or a ciphertext lifted from another vault file kind
 * (those use other AADs, or none), fails the tag instead of parsing.
 *
 * Plaintext v1 is accepted only until the one-way "sealed" flag is set in the
 * keychain (vaultFs migration). After that a plaintext index is treated as
 * corruption, not data: someone with file access could otherwise replace the
 * sealed index with a planted plaintext one and have it read (and re-sealed)
 * as genuine.
 *
 * Fail-safe rule, as before: only a MISSING file reads as empty. A torn,
 * truncated, undecryptable or unknown-format file throws
 * VaultIndexCorruptedError, and a key that cannot be read right now propagates
 * the caller's lock error; neither may turn into an empty list that a later
 * save writes over the real index.
 *
 * Writes go to `index.json.tmp` and are then renamed over index.json. Where
 * the rename is not atomic (expo-file-system's legacy moveAsync deletes the
 * target, then moves), a crash between the two leaves no index.json and a
 * complete temp file; readIndexWith adopts that temp file when it decodes
 * under the same rules, instead of reading the vault as empty.
 *
 * Entries are shape-checked on read: an id becomes a file name
 * (`vault/{id}.bin`), so one that is not a plain token is treated as
 * corruption, never as a path.
 *
 * Pure: storage, key access and the flag are injected, so the node tests drive
 * the same code the app runs.
 */

import { encryptBytes, decryptBytes } from '../lib/cipher';
import { utf8ToBytes, bytesToUtf8, concatBytes } from '../lib/bytes';

export const INDEX_V2_FORMAT = 'sk-vault-index/2';
const MAGIC = utf8ToBytes('SKVI');
const VERSION = 0x02;
/** The 5-byte header, also the AAD. */
export const INDEX_V2_HEADER = concatBytes(MAGIC, new Uint8Array([VERSION]));

/**
 * Thrown when index.json exists but cannot be read or parsed (a torn write,
 * truncation, a failed tag, an unknown format, or a plaintext index after the
 * vault was sealed). Distinct from a missing index, which reads as empty.
 */
export class VaultIndexCorruptedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultIndexCorruptedError';
  }
}

export function isSealedIndexBytes(bytes: Uint8Array): boolean {
  return bytes.length >= MAGIC.length && MAGIC.every((b, i) => bytes[i] === b);
}

export function encodeIndexV2<T>(key: Uint8Array, items: T[]): Uint8Array {
  const body = utf8ToBytes(JSON.stringify({ format: INDEX_V2_FORMAT, items }));
  return concatBytes(INDEX_V2_HEADER, encryptBytes(key, body, INDEX_V2_HEADER));
}

export interface DecodedIndex<T> {
  version: 1 | 2;
  items: T[];
}

/**
 * Decodes index bytes. `getKey` is called only for a sealed file, so a v1
 * read (pre-migration) never needs the key; its errors (the vault-locked
 * error) propagate unchanged, so a locked vault is never mistaken for
 * corruption.
 */
/** Item ids are minted as `{base36 time}-{base36 random}`; anything else is not ours. */
export const VAULT_ITEM_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

/** Minimal shape check for one index entry; the fields every reader dereferences. */
export function isIndexEntryShape(x: unknown): boolean {
  if (!x || typeof x !== 'object') return false;
  const e = x as Record<string, unknown>;
  return (
    typeof e.id === 'string' &&
    VAULT_ITEM_ID_RE.test(e.id) &&
    (e.kind === 'photo' || e.kind === 'video' || e.kind === 'audio') &&
    typeof e.createdAt === 'string' &&
    typeof e.sha256 === 'string' &&
    typeof e.fingerprint === 'string'
  );
}

function checkedItems<T>(items: unknown[]): T[] {
  if (!items.every(isIndexEntryShape)) {
    throw new VaultIndexCorruptedError('vault index holds an entry that is not a vault item (bad id or shape); refusing to use it');
  }
  return items as T[];
}

export async function decodeIndex<T>(
  bytes: Uint8Array,
  getKey: () => Promise<Uint8Array>,
  plaintextAllowed: boolean,
): Promise<DecodedIndex<T>> {
  if (isSealedIndexBytes(bytes)) {
    if (bytes.length < INDEX_V2_HEADER.length || bytes[MAGIC.length] !== VERSION) {
      throw new VaultIndexCorruptedError(
        `vault index has an unknown sealed version (${bytes[MAGIC.length] ?? 'none'}); refusing to read it as empty`,
      );
    }
    const key = await getKey();
    let plain: Uint8Array;
    try {
      plain = decryptBytes(key, bytes.subarray(INDEX_V2_HEADER.length), INDEX_V2_HEADER);
    } catch {
      throw new VaultIndexCorruptedError('sealed vault index failed authentication (torn, truncated or altered); refusing to read it as empty');
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(bytesToUtf8(plain));
    } catch {
      throw new VaultIndexCorruptedError('sealed vault index decrypted but did not parse');
    }
    const p = parsed as { format?: unknown; items?: unknown };
    if (p?.format !== INDEX_V2_FORMAT || !Array.isArray(p.items)) {
      throw new VaultIndexCorruptedError('sealed vault index has an unexpected body format');
    }
    return { version: 2, items: checkedItems<T>(p.items) };
  }
  if (!plaintextAllowed) {
    throw new VaultIndexCorruptedError(
      'vault index is plaintext but this vault was already sealed; a plaintext index here was not written by the app, so it is not trusted',
    );
  }
  try {
    const parsed = JSON.parse(bytesToUtf8(bytes)) as { items?: unknown };
    if (Array.isArray(parsed?.items)) return { version: 1, items: checkedItems<T>(parsed.items) };
  } catch (e) {
    if (e instanceof VaultIndexCorruptedError) throw e;
    // Fall through: an unparseable index is corruption, not emptiness.
  }
  throw new VaultIndexCorruptedError('vault index is corrupted; refusing to read it as empty');
}

/** Storage the index needs. Paths are opaque strings. */
export interface IndexFs {
  exists(path: string): Promise<boolean>;
  readBytes(path: string): Promise<Uint8Array>;
  writeBytes(path: string, bytes: Uint8Array): Promise<void>;
  /** Rename over the target. Atomic where the platform allows; see the header for the fallback. */
  move(from: string, to: string): Promise<void>;
  remove(path: string): Promise<void>;
}

export interface IndexDeps {
  fs: IndexFs;
  path: string;
  /** The vault key; throws the lock error when it cannot be read now. */
  getKey(): Promise<Uint8Array>;
  /** True once the vault has been migrated to sealed-only (one-way). */
  isSealed(): Promise<boolean>;
}

function tmpPath(deps: IndexDeps): string {
  return `${deps.path}.tmp`;
}

async function decodeAt<T>(deps: IndexDeps, path: string): Promise<DecodedIndex<T>> {
  let bytes: Uint8Array;
  try {
    bytes = await deps.fs.readBytes(path);
  } catch (e) {
    throw new VaultIndexCorruptedError(`vault index exists but could not be read: ${String(e)}`);
  }
  // The flag is read only for a plaintext file: a sealed index never needs it.
  const plaintextAllowed = isSealedIndexBytes(bytes) ? false : !(await deps.isSealed());
  return decodeIndex<T>(bytes, deps.getKey, plaintextAllowed);
}

/** Reads the index. Missing reads as empty (version 0); everything else is fail-safe. */
export async function readIndexWith<T>(deps: IndexDeps): Promise<{ version: 0 | 1 | 2; items: T[] }> {
  if (!(await deps.fs.exists(deps.path))) {
    // A crash inside a non-atomic replace: index.json gone, the complete
    // temp file still there. Adopt it if it decodes; a temp file that does
    // not decode is a torn first write, and the vault is empty.
    const tmp = tmpPath(deps);
    if (await deps.fs.exists(tmp)) {
      let decoded: DecodedIndex<T> | null = null;
      try {
        decoded = await decodeAt<T>(deps, tmp);
      } catch (e) {
        if (!(e instanceof VaultIndexCorruptedError)) throw e; // locked: not a verdict on the file
      }
      if (decoded) {
        await deps.fs.move(tmp, deps.path);
        return decoded;
      }
    }
    return { version: 0, items: [] };
  }
  return decodeAt<T>(deps, deps.path);
}

/**
 * Writes the index sealed: temp file, then rename. Always writes v2, so any
 * save after the first unlock also migrates a v1 index.
 */
export async function writeIndexWith<T>(deps: IndexDeps, items: T[]): Promise<void> {
  const bytes = encodeIndexV2(await deps.getKey(), items);
  const tmp = tmpPath(deps);
  await deps.fs.writeBytes(tmp, bytes);
  await deps.fs.move(tmp, deps.path);
}

/**
 * One-time v1 → v2 migration; call under the index lock. Reads the plaintext
 * index once, writes it sealed over index.json (the rename removes the v1
 * file), then sets the one-way sealed flag, in that order: a crash between
 * the two leaves a sealed index and an unset flag, which the next call
 * finishes. A leftover temp file beside a good index is stale (the old code
 * wrote it in plaintext) and is deleted.
 *
 * Failure mode: a v1 index that does not parse throws
 * VaultIndexCorruptedError and nothing is written or flagged; the caller's
 * recovery (rebuild from the sealed records) applies. A locked key throws the
 * lock error and the migration retries on the next unlock.
 */
export async function migrateIndexWith(
  deps: IndexDeps,
  setSealed: () => Promise<void>,
): Promise<{ from: 0 | 1 | 2 }> {
  const current = await readIndexWith<unknown>(deps);
  if (current.version === 1) await writeIndexWith(deps, current.items);
  if (!(await deps.isSealed())) await setSealed();
  if ((await deps.fs.exists(deps.path)) && (await deps.fs.exists(tmpPath(deps)))) {
    await deps.fs.remove(tmpPath(deps)).catch(() => {});
  }
  return { from: current.version };
}
