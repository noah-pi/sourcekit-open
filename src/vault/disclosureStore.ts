// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Crypto-shredding disclosure store: burn destroys a key, not just a field.
 *
 * Before this, an item's disclosure state (master seed included) was one JSON
 * blob sealed with the vault-wide key, and burn rewrote it without the seed.
 * Any earlier copy of that file (a backup made before the burn, for one) still
 * opened under the same vault key, so the seed was not destroyed, only
 * dropped from the current file.
 *
 * Now each item has its own random 256-bit key in the keychain
 * (WHEN_UNLOCKED_THIS_DEVICE_ONLY), and the seed is sealed under it. Burn
 * deletes that key first and reads it back to confirm it is gone; only then is
 * the file rewritten without the seed. Every copy of the seed ciphertext under
 * that key, current or old, is then undecryptable. A key that will not delete
 * is an error the scheduler records as burnFailure; it is never reported as
 * burned.
 *
 * File layout ({itemId}.json in documentDirectory/disclosure/):
 *   [ 'SKDS' ][ 0x02 ][ vault-key AES-GCM blob ]
 *   outer AAD = header || '|' || itemId   (a file moved to another item's
 *                                          name fails the tag)
 *   outer plaintext = Envelope JSON: the state without the seed, plus
 *   seedBox = base64 AES-GCM(itemKey, seed), AAD 'sk-disclosure-seed/2|' || itemId
 * Two layers on purpose: the claims stay under the vault key (burn does not
 * destroy them; it removes the ability to prove withheld ones, see burn.ts),
 * and destroying the vault key alone also makes every seed box unreachable.
 * Each item key encrypts only that item's seed, so no key is shared across
 * items; nonces are 96 random bits per encryption (cipher.ts).
 *
 * Burn is three steps, each crash-safe:
 *   1. write the burned state with the seed box still present and
 *      pendingBurn set (records the intent durably);
 *   2. delete the item key, then read it back to confirm it is gone;
 *   3. write the burned state with no seed box.
 * A crash after 1 leaves pendingBurn with the key present: the next load
 * finishes the burn (steps 2 and 3), so a manual burn with no schedule is not
 * lost. A crash after 2 reads back as burned, because the key is gone. If step
 * 2 fails, the pre-burn file is put back and save throws.
 *
 * The keychain alias is a SHA-256 of the item id (disclosureKeyAlias), so it
 * can be computed with the vault locked or the file gone: deleteItem and
 * destroyVault can always find the key to destroy.
 *
 * Migration: a v1 file (whole state, seed included, sealed under the vault key
 * with no AAD) loads as before and is rewritten as v2 by migrate() or the next
 * save. Copies of the v1 file made before migration (a backup made before this
 * version) still open with the vault key wherever both survive; this cannot
 * reach them, and the burn wording says so.
 *
 * Pure: file storage, the keychain and the vault key are injected, so the node
 * tests drive this exact code with an in-memory key store.
 */

import { sha256 } from '@noble/hashes/sha256';
import type { DisclosureItemState, DisclosureStore } from '../disclosure/burn';
import { encryptBytes, decryptBytes } from '../lib/cipher';
import { utf8ToBytes, bytesToUtf8, concatBytes, bytesToHex, hexToBytes, bytesToBase64, base64ToBytes, equalBytes } from '../lib/bytes';

export const DISCLOSURE_V2_FORMAT = 'sk-disclosure-state/2';
const MAGIC = utf8ToBytes('SKDS');
const HEADER = concatBytes(MAGIC, new Uint8Array([0x02]));

/** Item ids become file names and keychain aliases; anything else is refused. */
const ITEM_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

export function isDisclosureItemId(itemId: string): boolean {
  return ITEM_ID_RE.test(itemId);
}

function assertItemId(itemId: string): void {
  if (!isDisclosureItemId(itemId)) throw new Error('disclosure store: not a vault item id');
}

/**
 * Keychain alias for an item's key: `skdk_` + 40 hex of SHA-256 over a
 * domain-separated id. Deterministic and needs no key, so a delete can always
 * find it; item ids carry 31 random bits, so the alias does not give the id
 * (and its capture time) back by enumeration.
 */
export function disclosureKeyAlias(itemId: string): string {
  return `skdk_${bytesToHex(sha256(utf8ToBytes(`sk-disclosure-key-alias/1|${itemId}`))).slice(0, 40)}`;
}

function outerAad(itemId: string): Uint8Array {
  return concatBytes(HEADER, utf8ToBytes(`|${itemId}`));
}

function seedAad(itemId: string): Uint8Array {
  return utf8ToBytes(`sk-disclosure-seed/2|${itemId}`);
}

/** Per-item key storage (the keychain in the app). */
export interface ItemKeyStore {
  /** The key, or null when no such item exists. Throws when the store cannot be read. */
  get(alias: string): Promise<Uint8Array | null>;
  set(alias: string, key: Uint8Array): Promise<void>;
  delete(alias: string): Promise<void>;
}

/** The disclosure directory, by file name. */
export interface DisclosureFs {
  list(): Promise<string[]>;
  /** Null when the file does not exist. */
  read(name: string): Promise<Uint8Array | null>;
  /**
   * Writes `${name}.tmp`, then renames it over `name`. Where the rename is
   * not atomic, a crash can leave only the temp file; reads adopt it.
   */
  writeAtomic(name: string, bytes: Uint8Array): Promise<void>;
  /** Rename a file over another (used to adopt a stranded temp file). */
  move(from: string, to: string): Promise<void>;
  remove(name: string): Promise<void>;
}

/** The vault key's role here: the outer layer, plus reading v1 files. */
export interface VaultSealer {
  seal(plain: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  /** Null on a failed tag; throws when the vault key cannot be read now. */
  open(blob: Uint8Array, aad: Uint8Array): Promise<Uint8Array | null>;
  /** v1 reader: the no-AAD vault-key JSON seal. Null when it does not open; throws when locked. */
  openLegacyJson(blob: Uint8Array): Promise<unknown | null>;
}

export interface ShreddingStoreDeps {
  fs: DisclosureFs;
  keys: ItemKeyStore;
  vault: VaultSealer;
  randomKey(): Uint8Array;
  now?(): Date;
}

type StoredState = Omit<DisclosureItemState, 'masterSeedHex'>;

interface Envelope {
  format: typeof DISCLOSURE_V2_FORMAT;
  itemId: string;
  state: StoredState;
  /** Base64 seed ciphertext under the item key; null once burned (or the key was lost). */
  seedBox: string | null;
  /** Set between burn steps 1 and 3; see the header. */
  pendingBurn?: { at: string };
}

type Raw =
  | { kind: 'missing' }
  | { kind: 'v2'; env: Envelope; bytes: Uint8Array }
  | { kind: 'v1'; state: DisclosureItemState; bytes: Uint8Array }
  | { kind: 'unreadable' };

export const BURN_KEY_NOT_DESTROYED =
  'lock failed: the exhibit’s disclosure key could not be confirmed deleted, so nothing was destroyed and this exhibit is not locked';

function fileName(itemId: string): string {
  return `${itemId}.json`;
}

function isV2Bytes(bytes: Uint8Array): boolean {
  return bytes.length > HEADER.length && HEADER.every((b, i) => bytes[i] === b);
}

/**
 * The persisted form: no seed, no load-time annotation, and the two facts
 * only the store may assert (burnErasure, seedFormerlyUnderVaultKey) taken
 * from what is stored, never from the caller's copy.
 */
function withoutSeed(state: DisclosureItemState, raw: Raw): StoredState {
  const copy: DisclosureItemState = { ...state };
  delete copy.masterSeedHex;
  delete copy.seedCustody;
  delete copy.burnErasure;
  delete copy.seedFormerlyUnderVaultKey;
  const stored = raw.kind === 'v2' ? (raw.env.state as DisclosureItemState) : null;
  if (stored?.burnErasure) copy.burnErasure = stored.burnErasure;
  if (raw.kind === 'v1' || stored?.seedFormerlyUnderVaultKey) copy.seedFormerlyUnderVaultKey = true;
  return copy;
}

export type ShreddingDisclosureStore = Omit<DisclosureStore, 'migrate'> & {
  migrate(): Promise<{ migrated: number; failed: number }>;
  /** Item delete: destroys the key, then the file. False when the key delete could not be confirmed. */
  destroyItem(itemId: string): Promise<boolean>;
};

export function createShreddingDisclosureStore(deps: ShreddingStoreDeps): ShreddingDisclosureStore {
  const now = () => (deps.now ? deps.now() : new Date());

  // Per-item serialization: a save reads the stored envelope to decide what
  // to do (refuse a resurrect, find the old seed box), so two saves of one
  // item must not interleave.
  const queues = new Map<string, Promise<unknown>>();
  function withItem<T>(itemId: string, fn: () => Promise<T>): Promise<T> {
    const prev = queues.get(itemId) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    queues.set(itemId, next.catch(() => {}));
    return next;
  }

  async function decodeBytes(itemId: string, bytes: Uint8Array): Promise<Raw> {
    if (isV2Bytes(bytes)) {
      const plain = await deps.vault.open(bytes.subarray(HEADER.length), outerAad(itemId));
      if (!plain) return { kind: 'unreadable' };
      try {
        const env = JSON.parse(bytesToUtf8(plain)) as Envelope;
        if (env.format !== DISCLOSURE_V2_FORMAT || env.itemId !== itemId || !env.state) return { kind: 'unreadable' };
        if (env.seedBox !== null && typeof env.seedBox !== 'string') return { kind: 'unreadable' };
        return { kind: 'v2', env, bytes };
      } catch {
        return { kind: 'unreadable' };
      }
    }
    const legacy = (await deps.vault.openLegacyJson(bytes)) as DisclosureItemState | null;
    // The id inside must match the file name, or a v1 file copied over
    // another item's name would be read as that item.
    if (!legacy || typeof legacy !== 'object' || legacy.itemId !== itemId) return { kind: 'unreadable' };
    return { kind: 'v1', state: legacy, bytes };
  }

  async function readRaw(itemId: string): Promise<Raw> {
    const name = fileName(itemId);
    const bytes = await deps.fs.read(name);
    if (bytes) return decodeBytes(itemId, bytes);
    // A crash inside a non-atomic replace leaves only the temp file. Adopt
    // it if it opens as this item's state; otherwise the item has none.
    const tmp = await deps.fs.read(`${name}.tmp`);
    if (!tmp) return { kind: 'missing' };
    const raw = await decodeBytes(itemId, tmp);
    if (raw.kind === 'unreadable') return { kind: 'missing' };
    await deps.fs.move(`${name}.tmp`, name);
    return raw;
  }

  async function writeEnv(env: Envelope): Promise<void> {
    const sealed = await deps.vault.seal(utf8ToBytes(JSON.stringify(env)), outerAad(env.itemId));
    await deps.fs.writeAtomic(fileName(env.itemId), concatBytes(HEADER, sealed));
  }

  /** Deletes the key and reads it back; throws unless it is confirmed gone. */
  async function destroyKey(alias: string): Promise<void> {
    let gone = false;
    let why = '';
    try {
      await deps.keys.delete(alias);
      gone = (await deps.keys.get(alias)) === null;
      if (!gone) why = 'key still present after delete';
    } catch (e) {
      why = e instanceof Error ? e.message : String(e);
    }
    if (!gone) throw new Error(`${BURN_KEY_NOT_DESTROYED} (${why})`);
  }

  /** Burn steps 2 and 3 for an envelope that already records the burn (step 1). */
  async function finishBurn(itemId: string, env: Envelope, restoreBytes: Uint8Array | null): Promise<void> {
    try {
      await destroyKey(disclosureKeyAlias(itemId));
    } catch (e) {
      // Put the pre-burn file back so the stored state is plainly unburned.
      if (restoreBytes) await deps.fs.writeAtomic(fileName(itemId), restoreBytes).catch(() => {});
      throw e;
    }
    // Step 3: drop the box. If this write fails the key is already gone, and
    // load finishes it (pendingBurn + no key reads as burned).
    await writeEnv({ format: DISCLOSURE_V2_FORMAT, itemId, state: env.state, seedBox: null }).catch(() => {});
  }

  async function loadUnlocked(itemId: string): Promise<DisclosureItemState | null> {
    const raw = await readRaw(itemId);
    if (raw.kind === 'missing' || raw.kind === 'unreadable') return null;
    if (raw.kind === 'v1') return raw.state;
    const { env } = raw;
    if (env.seedBox === null) return { ...env.state } as DisclosureItemState;

    const alias = disclosureKeyAlias(itemId);
    // A keychain read error is not a missing key: it propagates (load returns
    // null) rather than yielding a seedless state the UI would show as locked.
    const key = await deps.keys.get(alias);
    if (key === null) {
      if (env.pendingBurn) {
        // Burn steps 1 and 2 completed: the seed is destroyed. Finish step 3
        // opportunistically; the state already records the burn.
        await writeEnv({ format: DISCLOSURE_V2_FORMAT, itemId, state: env.state, seedBox: null }).catch(() => {});
        return { ...env.state } as DisclosureItemState;
      }
      // Not a recorded burn: the key is gone (keychain reset or loss). The
      // seed cannot be recovered; say so rather than call it burned.
      const lost: DisclosureItemState = { ...(env.state as DisclosureItemState) };
      lost.seedLost = { detectedAt: now().toISOString() };
      return lost;
    }
    if (env.pendingBurn) {
      // Step 1 landed and the process died before step 2. The burn was
      // asked for and recorded, so finish it now; a manual lock has no
      // schedule that would retry it.
      try {
        await finishBurn(itemId, env, null);
        return { ...env.state } as DisclosureItemState;
      } catch (e) {
        let seed: Uint8Array;
        try {
          seed = decryptBytes(key, base64ToBytes(env.seedBox), seedAad(itemId));
        } catch {
          return null;
        }
        // Not burned: report it, with the seed, so the UI says so and the
        // scheduler can retry a scheduled burn.
        const at = env.pendingBurn.at;
        const state: DisclosureItemState = { ...(env.state as DisclosureItemState), masterSeedHex: bytesToHex(seed), seedCustody: 'item-key' };
        delete state.burnedAt;
        delete state.burnErasure;
        state.events = state.events.filter((ev) => !(ev.type === 'burn' && ev.at === at));
        state.burnFailure = { at, error: e instanceof Error ? e.message : String(e) };
        return state;
      }
    }
    let seed: Uint8Array;
    try {
      seed = decryptBytes(key, base64ToBytes(env.seedBox), seedAad(itemId));
    } catch {
      return null;
    }
    return { ...(env.state as DisclosureItemState), masterSeedHex: bytesToHex(seed), seedCustody: 'item-key' };
  }

  async function saveUnlocked(state: DisclosureItemState): Promise<void> {
    const itemId = state.itemId;
    assertItemId(itemId);
    const raw = await readRaw(itemId);
    const alias = disclosureKeyAlias(itemId);
    // A file that exists but does not open (altered, or sealed under another
    // vault key) could be a burned state: writing over it could put a seed
    // back. Refuse; nothing is written.
    if (raw.kind === 'unreadable') throw new Error(`disclosure store: the stored state of '${itemId}' does not open; refusing to overwrite it`);

    if (state.masterSeedHex !== undefined) {
      if (!/^[0-9a-f]{64}$/.test(state.masterSeedHex)) throw new Error('disclosure store: master seed is malformed');
      // Never write a seed back over a burn. The disclosure screen can hold
      // a pre-burn state in memory while the scheduler burns the item; a
      // policy change saved from that stale copy would otherwise restore
      // the seed the burn destroyed.
      if (raw.kind === 'v2' && (raw.env.seedBox === null || raw.env.pendingBurn)) {
        throw new Error(`disclosure store: item '${itemId}' is locked; refusing to write its seed back`);
      }
      let key = await deps.keys.get(alias);
      if (!key) {
        const fresh = deps.randomKey();
        if (fresh.length !== 32) throw new Error('disclosure store: item key must be 32 bytes');
        await deps.keys.set(alias, fresh);
        // Read back: a keychain write that silently did not persist would
        // seal a seed nobody can open.
        const check = await deps.keys.get(alias);
        if (!check || !equalBytes(check, fresh)) throw new Error('disclosure store: the item key did not persist in the keychain');
        key = fresh;
      }
      const seedBox = bytesToBase64(encryptBytes(key, hexToBytes(state.masterSeedHex), seedAad(itemId)));
      const clean = withoutSeed(state, raw);
      delete (clean as DisclosureItemState).seedLost;
      delete (clean as DisclosureItemState).burnErasure;
      await writeEnv({ format: DISCLOSURE_V2_FORMAT, itemId, state: clean, seedBox });
      return;
    }

    const clean = withoutSeed(state, raw);
    if (raw.kind === 'v2' && raw.env.seedBox !== null) {
      // Dropping a stored seed is only ever a burn. A seedless state with no
      // burn recorded is a caller bug (or a stale copy) and must not silently
      // destroy the seed, nor leave a seedless file that reads as locked.
      if (state.burnedAt === undefined && state.seedLost === undefined) {
        throw new Error(`disclosure store: refusing to drop the seed of '${itemId}' without a recorded lock`);
      }
      // Step 1: record the burn with the box still present. burnErasure is
      // the store's own claim, set only on this path; a lost key is not a
      // deletion this store performed.
      if (state.seedLost === undefined) (clean as DisclosureItemState).burnErasure = 'item-key-deleted';
      else delete (clean as DisclosureItemState).burnErasure;
      const at = state.burnedAt ?? now().toISOString();
      const env: Envelope = { format: DISCLOSURE_V2_FORMAT, itemId, state: clean, seedBox: raw.env.seedBox, pendingBurn: { at } };
      await writeEnv(env);
      // Steps 2 and 3.
      await finishBurn(itemId, env, raw.bytes);
      return;
    }
    // v1 (seed under the vault key, no item key to destroy), already burned,
    // or missing: write the seedless state. For v1 this is an overwrite, not
    // a key destruction; migrate() runs before the scheduler so the normal
    // case never lands here with a seed on disk. Any stray item key goes too.
    // burnErasure is carried over from the stored burn only (withoutSeed).
    await writeEnv({ format: DISCLOSURE_V2_FORMAT, itemId, state: clean, seedBox: null });
    try {
      await deps.keys.delete(alias);
    } catch {
      // Nothing was sealed under it on this path.
    }
  }

  async function listIds(): Promise<string[]> {
    try {
      const names = await deps.fs.list();
      // Only {id}.json: {id}.chunks.json and leftover temp files are not
      // disclosure states.
      return names
        .filter((f) => f.endsWith('.json') && !f.endsWith('.chunks.json'))
        .map((f) => f.slice(0, -'.json'.length))
        .filter(isDisclosureItemId);
    } catch {
      return [];
    }
  }

  return {
    listIds,

    async load(itemId: string): Promise<DisclosureItemState | null> {
      if (!isDisclosureItemId(itemId)) return null;
      try {
        return await withItem(itemId, () => loadUnlocked(itemId));
      } catch {
        return null;
      }
    },

    save(state: DisclosureItemState): Promise<void> {
      return withItem(state.itemId, () => saveUnlocked(state));
    },

    async migrate(): Promise<{ migrated: number; failed: number }> {
      let migrated = 0;
      let failed = 0;
      for (const id of await listIds()) {
        try {
          await withItem(id, async () => {
            const raw = await readRaw(id);
            if (raw.kind !== 'v1') return;
            await saveUnlocked(raw.state);
            migrated++;
          });
        } catch {
          failed++;
        }
      }
      return { migrated, failed };
    },

    destroyItem(itemId: string): Promise<boolean> {
      assertItemId(itemId);
      return withItem(itemId, async () => {
        let ok = true;
        try {
          await destroyKey(disclosureKeyAlias(itemId));
        } catch {
          ok = false;
        }
        // The file goes either way: with the outer layer under the vault key
        // and the item deleted, nothing should read it again.
        await deps.fs.remove(fileName(itemId)).catch(() => {});
        await deps.fs.remove(`${fileName(itemId)}.tmp`).catch(() => {});
        return ok;
      });
    },
  };
}
