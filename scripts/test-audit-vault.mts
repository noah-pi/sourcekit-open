// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Audit fixes, vault area: sealed v2 index (#3), crypto-shredding burn (#8),
 * pHash never decides trust (#19), and the PIN lockout clock (lockoutPolicy).
 * Run: npx tsx scripts/test-audit-vault.mts
 *
 * Drives the pure cores the app runs (indexCodec.ts, disclosureStore.ts,
 * burn.ts, lockoutPolicy.ts) against in-memory storage, with crash and
 * failure injection. The expo bindings (vaultFs.ts, disclosureStoreApp.ts,
 * the native module) need a device and are not exercised here.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from '@noble/hashes/utils';
import { sha256 } from '@noble/hashes/sha256';
import { p256 } from '@noble/curves/p256';
import { encryptBytes, decryptBytes } from '../src/lib/cipher';
import { utf8ToBytes, bytesToUtf8, bytesToHex, concatBytes, base64ToBytes } from '../src/lib/bytes';
import {
  encodeIndexV2, readIndexWith, writeIndexWith, migrateIndexWith, VaultIndexCorruptedError,
  INDEX_V2_HEADER, type IndexDeps,
} from '../src/vault/indexCodec';
import {
  createShreddingDisclosureStore, disclosureKeyAlias, BURN_KEY_NOT_DESTROYED,
  type ItemKeyStore, type DisclosureFs, type VaultSealer,
} from '../src/vault/disclosureStore';
import {
  applyBurn, runBurnScheduler, burnFinalityWording, burnedOpenError, openForItem,
  BURN_FINALITY_WORDING, BURN_FINALITY_WORDING_LEGACY, BURN_FINALITY_MIGRATED_NOTE, SEED_LOST_WORDING,
  type DisclosureItemState,
} from '../src/disclosure/burn';
import {
  stateAfterFailure, remainingLockMs, parseStoredLockout, MAX_LOCK_MS, BASE_LOCK_MS,
} from '../src/vault/lockoutPolicy';
import { resolveSignerTrust } from '../src/lib/trustProvider';
import { hammingDistanceHex } from '../src/lib/phash';
import {
  buildC2paSegment, extractC2paStore, parseManifest, verifyManifest, SOFT_BINDING_ALG_PHASH,
} from '../archive/handrolled-verifier/c2pa';
import { matchDetachedManifest } from '../src/provenance/detached';
import { buildSelfSignedCert } from '../src/lib/cert';

let passed = 0;
let failed = 0;
function check(name: string, cond: boolean, detail = ''): void {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
  if (cond) passed++;
  else failed++;
}
async function throwsAsync(fn: () => Promise<unknown>): Promise<Error | null> {
  try {
    await fn();
    return null;
  } catch (e) {
    return e instanceof Error ? e : new Error(String(e));
  }
}
function contains(hay: Uint8Array, needle: string): boolean {
  return Buffer.from(hay).includes(Buffer.from(needle, 'utf8'));
}

// ---------------------------------------------------------------------------
console.log('— cipher: AAD binding —');
{
  const key = randomBytes(32);
  const pt = utf8ToBytes('hello');
  const a = encryptBytes(key, pt, utf8ToBytes('A'));
  check('AAD round-trips', bytesToUtf8(decryptBytes(key, a, utf8ToBytes('A'))) === 'hello');
  check('wrong AAD fails the tag', (() => { try { decryptBytes(key, a, utf8ToBytes('B')); return false; } catch { return true; } })());
  check('missing AAD fails the tag', (() => { try { decryptBytes(key, a); return false; } catch { return true; } })());
  const legacy = encryptBytes(key, pt);
  check('no-AAD layout still opens without AAD', bytesToUtf8(decryptBytes(key, legacy)) === 'hello');
  const nonces = new Set<string>();
  for (let i = 0; i < 2000; i++) nonces.add(bytesToHex(encryptBytes(key, pt).subarray(0, 12)));
  check('2000 encryptions under one key: 2000 distinct nonces', nonces.size === 2000);
}

// ---------------------------------------------------------------------------
console.log('\n— sealed v2 index —');

const LOCKED = 'Vault is locked; device authentication is required to read the vault key.';

function memFs(opts: { atomicMove: boolean }) {
  const files = new Map<string, Uint8Array>();
  const writes: Uint8Array[] = [];
  let crashAfterRemove = false;
  const fs = {
    exists: async (p: string) => files.has(p),
    readBytes: async (p: string) => {
      const b = files.get(p);
      if (!b) throw new Error('ENOENT');
      return b;
    },
    writeBytes: async (p: string, b: Uint8Array) => {
      writes.push(b);
      files.set(p, b);
    },
    move: async (from: string, to: string) => {
      const b = files.get(from);
      if (!b) throw new Error('ENOENT');
      if (!opts.atomicMove) {
        // expo-file-system legacy moveAsync: delete the target, then move.
        files.delete(to);
        if (crashAfterRemove) {
          crashAfterRemove = false;
          throw new Error('simulated crash between remove and move');
        }
      }
      files.set(to, b);
      files.delete(from);
    },
    remove: async (p: string) => {
      files.delete(p);
    },
  };
  return { fs, files, writes, crashNextMoveAfterRemove: () => { crashAfterRemove = true; } };
}

const FP = 'f1ngerpr1nt'.padEnd(64, '0');
const SHA = 'abc123'.padEnd(64, 'e');
function entry(id: string, extra: Record<string, unknown> = {}) {
  return { id, kind: 'photo', createdAt: '2026-12-01T10:00:00.000Z', sha256: SHA, bytes: 10, mime: 'image/jpeg', fingerprint: FP, motionVerdict: null, hasLocation: true, phash: '0123456789abcdef', ...extra };
}

{
  const key = randomBytes(32);
  let sealed = false;
  let locked = false;
  const m = memFs({ atomicMove: false });
  const deps: IndexDeps = {
    fs: m.fs,
    path: 'vault/index.json',
    getKey: async () => {
      if (locked) throw new Error(LOCKED);
      return key;
    },
    isSealed: async () => sealed,
  };

  check('missing index reads as empty (version 0)', (await readIndexWith(deps)).version === 0);

  // A v1 plaintext index from an older build.
  const v1 = utf8ToBytes(JSON.stringify({ items: [entry('mk1-aaaaaa'), entry('mk2-bbbbbb')] }));
  m.files.set('vault/index.json', v1);
  m.files.set('vault/index.json.tmp', v1); // stale plaintext temp left by the old writer
  const r1 = await readIndexWith(deps);
  check('v1 plaintext reads before migration', r1.version === 1 && r1.items.length === 2);

  locked = true;
  const lockedMigrate = await throwsAsync(() => migrateIndexWith(deps, async () => { sealed = true; }));
  check('migration with a locked key: lock error, not corruption', lockedMigrate?.message === LOCKED && !(lockedMigrate instanceof VaultIndexCorruptedError));
  check('…and nothing changed (still v1, flag unset)', !sealed && bytesToUtf8(m.files.get('vault/index.json')!) === bytesToUtf8(v1));
  locked = false;

  m.writes.length = 0;
  const mig = await migrateIndexWith(deps, async () => { sealed = true; });
  const onDisk = m.files.get('vault/index.json')!;
  check('migration reports from v1', mig.from === 1);
  check('migration sets the one-way sealed flag', sealed);
  check('index.json is now sealed (SKVI header)', bytesToHex(onDisk.subarray(0, 5)) === bytesToHex(INDEX_V2_HEADER));
  check('no plaintext fingerprint, sha256 or pHash in the sealed file', !contains(onDisk, FP) && !contains(onDisk, SHA) && !contains(onDisk, '0123456789abcdef'));
  check('no write during migration carried plaintext', m.writes.every((w) => !contains(w, FP)));
  check('stale plaintext temp file deleted', !m.files.has('vault/index.json.tmp'));
  const r2 = await readIndexWith<{ id: string }>(deps);
  check('v2 reads back the same entries', r2.version === 2 && r2.items.map((x) => x.id).join() === 'mk1-aaaaaa,mk2-bbbbbb');

  // Planting a plaintext index after sealing is refused.
  m.files.set('vault/index.json', utf8ToBytes(JSON.stringify({ items: [entry('planted-zzzzzz')] })));
  const planted = await throwsAsync(() => readIndexWith(deps));
  check('plaintext index after sealing: VaultIndexCorruptedError', planted instanceof VaultIndexCorruptedError);

  // Tampering.
  const good = encodeIndexV2(key, [entry('mk1-aaaaaa')]);
  const flipped = new Uint8Array(good);
  flipped[flipped.length - 3] ^= 1;
  m.files.set('vault/index.json', flipped);
  check('flipped ciphertext bit: corruption', (await throwsAsync(() => readIndexWith(deps))) instanceof VaultIndexCorruptedError);
  const ver = new Uint8Array(good);
  ver[4] = 3;
  m.files.set('vault/index.json', ver);
  check('unknown version byte: corruption', (await throwsAsync(() => readIndexWith(deps))) instanceof VaultIndexCorruptedError);
  m.files.set('vault/index.json', encodeIndexV2(randomBytes(32), [entry('mk1-aaaaaa')]));
  check('index sealed under another key: corruption', (await throwsAsync(() => readIndexWith(deps))) instanceof VaultIndexCorruptedError);
  m.files.set('vault/index.json', good.subarray(0, good.length - 5));
  check('truncated index: corruption', (await throwsAsync(() => readIndexWith(deps))) instanceof VaultIndexCorruptedError);
  // A record replayed as the index (vault-key blob, no header/AAD) does not parse as an index.
  m.files.set('vault/index.json', encryptBytes(key, utf8ToBytes(JSON.stringify({ items: [] }))));
  check('vault-key blob without the index header: corruption', (await throwsAsync(() => readIndexWith(deps))) instanceof VaultIndexCorruptedError);

  // Ids become file names: a traversal id is corruption, never a path.
  m.files.set('vault/index.json', encodeIndexV2(key, [entry('../../Library/x')]));
  check('entry id with a path: corruption', (await throwsAsync(() => readIndexWith(deps))) instanceof VaultIndexCorruptedError);

  // Locked key on a sealed index propagates the lock error.
  m.files.set('vault/index.json', good);
  locked = true;
  const lk = await throwsAsync(() => readIndexWith(deps));
  check('locked key on a sealed index: lock error, not corruption, not empty', lk?.message === LOCKED);
  locked = false;

  // Non-atomic move: crash after the target was deleted. The temp file holds the new index.
  await writeIndexWith(deps, [entry('mk1-aaaaaa')]);
  m.crashNextMoveAfterRemove();
  const crash = await throwsAsync(() => writeIndexWith(deps, [entry('mk1-aaaaaa'), entry('mk3-cccccc')]));
  check('simulated crash mid-replace leaves no index.json', crash !== null && !m.files.has('vault/index.json') && m.files.has('vault/index.json.tmp'));
  const rec = await readIndexWith<{ id: string }>(deps);
  check('read adopts the complete temp file, not an empty vault', rec.items.length === 2 && m.files.has('vault/index.json') && !m.files.has('vault/index.json.tmp'));
  // A torn temp file with no index: empty (first write torn), and nothing adopted.
  m.files.delete('vault/index.json');
  m.files.set('vault/index.json.tmp', good.subarray(0, 20));
  const torn = await readIndexWith(deps);
  check('torn temp file with no index: empty, not adopted', torn.version === 0 && !m.files.has('vault/index.json'));
  // A planted plaintext temp file after sealing is not adopted.
  m.files.set('vault/index.json.tmp', utf8ToBytes(JSON.stringify({ items: [entry('planted-zzzzzz')] })));
  check('plaintext temp file after sealing: not adopted', (await readIndexWith(deps)).version === 0 && !m.files.has('vault/index.json'));

  // A v1 index that does not parse: migration throws corruption and flags nothing.
  sealed = false;
  m.files.set('vault/index.json', utf8ToBytes('{"items": [ torn'));
  const bad = await throwsAsync(() => migrateIndexWith(deps, async () => { sealed = true; }));
  check('unparseable v1: corruption, flag not set, file untouched', bad instanceof VaultIndexCorruptedError && !sealed && bytesToUtf8(m.files.get('vault/index.json')!) === '{"items": [ torn');
}

// ---------------------------------------------------------------------------
console.log('\n— crypto-shredding disclosure store —');

class MemKeys implements ItemKeyStore {
  m = new Map<string, Uint8Array>();
  failDelete = false;
  ignoreDelete = false;
  failGet = false;
  async get(alias: string) {
    if (this.failGet) throw new Error('keychain unavailable');
    return this.m.get(alias) ?? null;
  }
  async set(alias: string, key: Uint8Array) {
    this.m.set(alias, new Uint8Array(key));
  }
  async delete(alias: string) {
    if (this.failDelete) throw new Error('errSecInteractionNotAllowed');
    if (this.ignoreDelete) return;
    this.m.delete(alias);
  }
}

function memDiscFs() {
  const files = new Map<string, Uint8Array>();
  let failWriteNo = -1; // fail the Nth writeAtomic (0-based) from arming
  let writeCount = 0;
  const history: Uint8Array[] = [];
  const fs: DisclosureFs = {
    list: async () => [...files.keys()],
    read: async (n) => files.get(n) ?? null,
    writeAtomic: async (n, b) => {
      const i = writeCount++;
      if (i === failWriteNo) throw new Error('simulated crash before write');
      history.push(b);
      files.set(n, b);
    },
    move: async (from, to) => {
      const b = files.get(from);
      if (!b) throw new Error('ENOENT');
      files.set(to, b);
      files.delete(from);
    },
    remove: async (n) => {
      files.delete(n);
    },
  };
  return { fs, files, history, failWrite: (nFromNow: number) => { failWriteNo = writeCount + nFromNow; } };
}

function vaultSealer(vaultKey: Uint8Array, isLocked: () => boolean): VaultSealer {
  return {
    seal: async (plain, aad) => {
      if (isLocked()) throw new Error(LOCKED);
      return encryptBytes(vaultKey, plain, aad);
    },
    open: async (blob, aad) => {
      if (isLocked()) throw new Error(LOCKED);
      try { return decryptBytes(vaultKey, blob, aad); } catch { return null; }
    },
    openLegacyJson: async (blob) => {
      if (isLocked()) throw new Error(LOCKED);
      try { return JSON.parse(bytesToUtf8(decryptBytes(vaultKey, blob))); } catch { return null; }
    },
  };
}

function itemState(itemId: string, seedHex: string, extra: Partial<DisclosureItemState> = {}): DisclosureItemState {
  return {
    itemId,
    createdAt: '2026-12-01T00:00:00.000Z',
    root: 'ab'.repeat(32),
    claims: [{ claimId: 'loc.city', family: 'location', rung: 1, value: 'Lisbon' }] as unknown as DisclosureItemState['claims'],
    inventoryAssertion: { entries: [], neverRecorded: [] } as unknown as DisclosureItemState['inventoryAssertion'],
    sealedBundle: {} as DisclosureItemState['sealedBundle'],
    masterSeedHex: seedHex,
    events: [{ type: 'commit', at: '2026-12-01T00:00:00.000Z' }],
    ...extra,
  };
}

function makeStore() {
  const vaultKey = randomBytes(32);
  let locked = false;
  const keys = new MemKeys();
  const disc = memDiscFs();
  const deps = { fs: disc.fs, keys, vault: vaultSealer(vaultKey, () => locked), randomKey: () => randomBytes(32) };
  return { store: createShreddingDisclosureStore(deps), deps, keys, disc, vaultKey, setLocked: (v: boolean) => { locked = v; } };
}

/** What an attacker holding the vault key (seized phone) gets from a copy of the file. */
function attackerOpen(vaultKey: Uint8Array, itemId: string, fileBytes: Uint8Array, keys: MemKeys): string | null {
  try {
    const header = fileBytes.subarray(0, 5);
    const env = JSON.parse(bytesToUtf8(decryptBytes(vaultKey, fileBytes.subarray(5), concatBytes(header, utf8ToBytes(`|${itemId}`)))));
    if (!env.seedBox) return null;
    const k = keys.m.get(disclosureKeyAlias(itemId));
    if (!k) return null;
    return bytesToHex(decryptBytes(k, base64ToBytes(env.seedBox), utf8ToBytes(`sk-disclosure-seed/2|${itemId}`)));
  } catch {
    return null;
  }
}

{
  const { store, keys, disc, vaultKey } = makeStore();
  const seed = bytesToHex(randomBytes(32));
  const id = 'mk1-aaaaaa';
  await store.save(itemState(id, seed));
  const file = disc.files.get(`${id}.json`)!;
  check('seeded save: file holds no seed hex', !contains(file, seed));
  check('seeded save: item key in the keychain under a hashed alias', keys.m.has(disclosureKeyAlias(id)) && !disclosureKeyAlias(id).includes(id));
  const loaded = await store.load(id);
  check('load returns the seed and marks item-key custody', loaded?.masterSeedHex === seed && loaded.seedCustody === 'item-key');
  check('pre-burn wording claims a key deletion', burnFinalityWording(loaded!) === BURN_FINALITY_WORDING);
  check('attacker with the vault key and a pre-burn copy gets the seed (before burn)', attackerOpen(vaultKey, id, file, keys) === seed);

  // Second item gets its own key.
  const id2 = 'mk2-bbbbbb';
  await store.save(itemState(id2, bytesToHex(randomBytes(32))));
  const k1 = keys.m.get(disclosureKeyAlias(id))!;
  const k2 = keys.m.get(disclosureKeyAlias(id2))!;
  check('two items, two different keys', bytesToHex(k1) !== bytesToHex(k2));
  // Swap files between items: AAD binds the id.
  disc.files.set(`${id2}.json`, file);
  check('item A’s file under item B’s name does not open', (await store.load(id2)) === null);

  // Burn.
  const preBurnCopy = file;
  const now = new Date('2026-12-08T00:00:00.000Z');
  await store.save(applyBurn(loaded!, now));
  check('burn: item key deleted from the keychain', !keys.m.has(disclosureKeyAlias(id)));
  const after = disc.files.get(`${id}.json`)!;
  const burned = await store.load(id);
  check('burn: stored state is burned, no seed, erasure recorded', burned?.masterSeedHex === undefined && burned?.burnedAt === now.toISOString() && burned?.burnErasure === 'item-key-deleted');
  check('burn: no seedBox left in the current file', attackerOpen(vaultKey, id, after, keys) === null);
  check('burn: the PRE-burn copy no longer yields the seed, even with the vault key', attackerOpen(vaultKey, id, preBurnCopy, keys) === null);
  check('every file version ever written lacks the seed hex', disc.history.every((h) => !contains(h, seed)));
  check('burned wording: key deletion, with the backup caveat', burnFinalityWording(burned!) === BURN_FINALITY_WORDING && BURN_FINALITY_WORDING.includes('backup'));
  check('opening a burned item throws the pinned burned: error', (() => { try { openForItem(burned!, 'sealed'); return false; } catch (e) { return (e as Error).message.startsWith('burned: the disclosure key was deleted'); } })());

  // Resurrect: the stale pre-burn copy in memory cannot write the seed back.
  const res = await throwsAsync(() => store.save({ ...loaded!, burnAfterHours: 24 }));
  check('stale seeded state cannot be saved over a burn', res !== null && !keys.m.has(disclosureKeyAlias(id)) && (await store.load(id))?.masterSeedHex === undefined);
  // Later seedless saves keep the erasure fact from the store, not the caller.
  await store.save({ ...burned!, burnErasure: undefined, events: [...burned!.events, { type: 'open', at: now.toISOString() }] });
  check('later save keeps burnErasure from what is stored', (await store.load(id))?.burnErasure === 'item-key-deleted');

  // destroyItem
  check('destroyItem: true, key and file gone', (await store.destroyItem(id2)) === true && !keys.m.has(disclosureKeyAlias(id2)) && !disc.files.has(`${id2}.json`));
}

{
  // A caller cannot claim an erasure it did not get.
  const { store } = makeStore();
  await store.save(itemState('mk9-zzzzzz', bytesToHex(randomBytes(32)), { burnErasure: 'item-key-deleted', seedFormerlyUnderVaultKey: true }));
  const l = await store.load('mk9-zzzzzz');
  check('seeded save drops caller-supplied burnErasure / seedFormerlyUnderVaultKey', l?.burnErasure === undefined && l?.seedFormerlyUnderVaultKey === undefined);
}

{
  // Key delete fails: not burned, file restored, error says so.
  const { store, keys } = makeStore();
  const seed = bytesToHex(randomBytes(32));
  const id = 'mk3-cccccc';
  await store.save(itemState(id, seed));
  const s = await store.load(id);
  keys.failDelete = true;
  const err = await throwsAsync(() => store.save(applyBurn(s!, new Date())));
  check('key delete throws: save throws the not-destroyed error', !!err && err.message.startsWith(BURN_KEY_NOT_DESTROYED));
  keys.failDelete = false;
  const back = await store.load(id);
  check('…and the item reads back unburned with its seed', back?.masterSeedHex === seed && back?.burnedAt === undefined);

  // Delete returns but the key is still there: also a failure.
  keys.ignoreDelete = true;
  const err2 = await throwsAsync(() => store.save(applyBurn(back!, new Date())));
  check('delete that leaves the key in place: not burned', !!err2 && (await store.load(id))?.masterSeedHex === seed);
  keys.ignoreDelete = false;

  // Seedless save without a recorded burn is refused.
  const noBurn = { ...back! };
  delete noBurn.masterSeedHex;
  const err3 = await throwsAsync(() => store.save(noBurn));
  check('dropping the seed without a recorded lock is refused', !!err3 && (await store.load(id))?.masterSeedHex === seed);
}

{
  // Crash between step 1 (pendingBurn written) and step 2 (key delete): the
  // next load finishes the burn. Simulated: key delete throws AND the restore
  // write fails, which leaves step 1 on disk with the key present.
  const { store, keys, disc, deps } = makeStore();
  const id = 'mk4-dddddd';
  await store.save(itemState(id, bytesToHex(randomBytes(32))));
  const s = await store.load(id);
  keys.failDelete = true;
  disc.failWrite(1); // write 0 = step 1, write 1 = restore → fails
  await throwsAsync(() => store.save(applyBurn(s!, new Date('2026-12-08T01:00:00.000Z'))));
  keys.failDelete = false;
  check('setup: key still present after the interrupted burn', keys.m.has(disclosureKeyAlias(id)));
  const fresh = createShreddingDisclosureStore(deps); // app restart
  const l = await fresh.load(id);
  check('next load finishes the recorded burn: key gone, state burned', !keys.m.has(disclosureKeyAlias(id)) && l?.masterSeedHex === undefined && l?.burnedAt === '2026-12-08T01:00:00.000Z');
}

{
  // Crash between step 2 (key deleted) and step 3 (box dropped).
  const { store, keys, disc, deps } = makeStore();
  const id = 'mk5-eeeeee';
  await store.save(itemState(id, bytesToHex(randomBytes(32))));
  const s = await store.load(id);
  disc.failWrite(1); // write 0 = step 1, write 1 = step 3 → fails (swallowed)
  await store.save(applyBurn(s!, new Date('2026-12-08T02:00:00.000Z')));
  check('setup: key gone, step 3 not written', !keys.m.has(disclosureKeyAlias(id)));
  const l = await createShreddingDisclosureStore(deps).load(id);
  check('reads as burned (pendingBurn + no key)', l?.masterSeedHex === undefined && l?.burnedAt === '2026-12-08T02:00:00.000Z' && l?.seedLost === undefined);
}

{
  // Locked vault and unreadable keychain: no fallback, nothing written.
  const { store, keys, disc, setLocked } = makeStore();
  const id = 'mk6-ffffff';
  await store.save(itemState(id, bytesToHex(randomBytes(32))));
  const before = disc.history.length;
  setLocked(true);
  check('locked vault: load returns null', (await store.load(id)) === null);
  check('locked vault: save throws, nothing written', (await throwsAsync(() => store.save(itemState(id, bytesToHex(randomBytes(32)))))) !== null && disc.history.length === before);
  setLocked(false);
  keys.failGet = true;
  const l = await store.load(id);
  check('keychain read error: load null, not "burned" or "lost"', l === null);
  keys.failGet = false;

  // Key lost without a burn: reported as lost, not burned.
  keys.m.delete(disclosureKeyAlias(id));
  const lost = await store.load(id);
  check('missing key without a recorded burn: seedLost, no burnedAt', !!lost?.seedLost && lost.burnedAt === undefined && lost.masterSeedHex === undefined);
  check('seed-lost wording is its own sentence', burnFinalityWording(lost!) === SEED_LOST_WORDING && !burnedOpenError(lost!).message.startsWith('burned:'));

  // Unreadable file: refuse to overwrite.
  const f = disc.files.get(`${id}.json`)!;
  const altered = new Uint8Array(f);
  altered[altered.length - 2] ^= 1;
  disc.files.set(`${id}.json`, altered);
  check('altered file: load null', (await store.load(id)) === null);
  check('altered file: save refuses to overwrite it', (await throwsAsync(() => store.save(itemState(id, bytesToHex(randomBytes(32)))))) !== null && disc.files.get(`${id}.json`) === altered);
}

{
  // Migration from v1 (whole state, seed included, vault key, no AAD).
  const { store, keys, disc, vaultKey } = makeStore();
  const seed = bytesToHex(randomBytes(32));
  const id = 'mk7-gggggg';
  const v1 = encryptBytes(vaultKey, utf8ToBytes(JSON.stringify(itemState(id, seed))));
  disc.files.set(`${id}.json`, v1);
  disc.files.set(`${id}.chunks.json`, encryptBytes(vaultKey, utf8ToBytes('{}')));
  disc.files.set(`${id}.json.tmp`, new Uint8Array([1, 2, 3]));
  disc.files.set('..%2Fevil.json', new Uint8Array([1]));
  check('listIds: only item states (no chunks, temps, odd names)', (await store.listIds()).join() === id);
  const legacyLoad = await store.load(id);
  check('v1 loads before migration, without item-key custody', legacyLoad?.masterSeedHex === seed && legacyLoad.seedCustody === undefined);
  check('legacy wording before migration', burnFinalityWording(legacyLoad!) === BURN_FINALITY_WORDING_LEGACY);
  const res = await store.migrate();
  check('migrate: one migrated, none failed', res.migrated === 1 && res.failed === 0);
  const after = disc.files.get(`${id}.json`)!;
  check('migrated file is v2 and holds no seed hex', bytesToUtf8(after.subarray(0, 4)) === 'SKDS' && !contains(after, seed));
  const m = await store.load(id);
  check('migrated: seed under a new item key, marked formerly under the vault key', m?.masterSeedHex === seed && keys.m.has(disclosureKeyAlias(id)) && m?.seedFormerlyUnderVaultKey === true);
  check('migrated wording adds the older-copies note', burnFinalityWording(m!) === `${BURN_FINALITY_WORDING} ${BURN_FINALITY_MIGRATED_NOTE}`);
  check('second migrate is a no-op', (await store.migrate()).migrated === 0);
  // The limit, stated: the old v1 copy still opens under the vault key.
  check('limit: a pre-migration v1 copy still opens with the vault key', JSON.parse(bytesToUtf8(decryptBytes(vaultKey, v1))).masterSeedHex === seed);

  // A v1 file copied over another item's name is refused.
  disc.files.set('mk8-hhhhhh.json', v1);
  check('v1 file under another item’s name: not read as that item', (await store.load('mk8-hhhhhh')) === null);
}

{
  // The scheduler end to end: migrate first, then burn what is due.
  const { store, keys, disc, vaultKey } = makeStore();
  const due = 'mka-iiiiii';
  const notDue = 'mkb-jjjjjj';
  disc.files.set(`${due}.json`, encryptBytes(vaultKey, utf8ToBytes(JSON.stringify(itemState(due, bytesToHex(randomBytes(32)), { burnAfterHours: 24 })))));
  await store.save(itemState(notDue, bytesToHex(randomBytes(32))));
  const burnedIds = await runBurnScheduler(store, new Date('2026-12-08T00:00:00.000Z'));
  check('scheduler: due v1 item migrated then burned by key deletion', burnedIds.join() === due && !keys.m.has(disclosureKeyAlias(due)) && (await store.load(due))?.burnErasure === 'item-key-deleted');
  check('scheduler: item with no policy untouched', (await store.load(notDue))?.masterSeedHex !== undefined);
}

{
  // Stranded temp file (non-atomic replace) is adopted.
  const { store, disc } = makeStore();
  const id = 'mkc-kkkkkk';
  const seed = bytesToHex(randomBytes(32));
  await store.save(itemState(id, seed));
  disc.files.set(`${id}.json.tmp`, disc.files.get(`${id}.json`)!);
  disc.files.delete(`${id}.json`);
  check('only the temp file left: adopted on load', (await store.load(id))?.masterSeedHex === seed && disc.files.has(`${id}.json`));
}

{
  // Wording is literal and no stronger.
  for (const [name, w] of [['key', BURN_FINALITY_WORDING], ['legacy', BURN_FINALITY_WORDING_LEGACY], ['lost', SEED_LOST_WORDING]] as const) {
    check(`${name} wording makes no absolute claim ("never", "destroyed", "anyone can ever")`, !/\bnever\b|destroyed|can ever/i.test(w), w);
  }
  check('key wording says the details stay readable', BURN_FINALITY_WORDING.includes('details themselves stay readable'));
  // Static: the UI renders the computed wording, not the constant.
  const panel = readFileSync('src/components/BurnPanel.tsx', 'utf8');
  check('BurnPanel renders burnFinalityWording(state)', panel.includes('burnFinalityWording(state)') && !panel.includes('{BURN_FINALITY_WORDING}'));
  check('BurnPanel no longer says "no one can ever open them"', !panel.includes('no one can ever open'));
}

// ---------------------------------------------------------------------------
console.log('\n— pHash never decides a tier, verdict or identity —');
{
  // 1. Static guard: who reads a pHash or soft binding, and how.
  const roots = ['src', 'app', 'archive/handrolled-verifier'];
  const files: string[] = [];
  const walk = (d: string) => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|tsx)$/.test(n)) files.push(p);
    }
  };
  roots.forEach(walk);
  const distanceUsers = files.filter((f) => !f.endsWith('src/lib/phash.ts') && /hammingDistanceHex/.test(readFileSync(f, 'utf8')));
  check('no app or verifier code computes a pHash distance (no matching path exists)', distanceUsers.length === 0, distanceUsers.join(', '));
  const softBindingReaders = files.filter((f) => {
    const t = readFileSync(f, 'utf8');
    return /\.softBinding\b/.test(t) || /\bsoftBinding\s*[?.]/.test(t);
  });
  check('soft binding is read only by the parser that fills it', softBindingReaders.every((f) => f.endsWith('archive/handrolled-verifier/c2pa.ts')), softBindingReaders.join(', '));
  // `.phash` as a property read; `com.verify.phash` is an assertion label, not a read.
  const phashReaders = files.filter((f) => /(?<!verify)\.phash\b/.test(readFileSync(f, 'utf8')));
  check('no code reads an index entry’s .phash', phashReaders.length === 0, phashReaders.join(', '));

  // 2. Trust: local history never lifts the tier; a pHash is not an input.
  const fp = 'aa'.repeat(32);
  const base = await resolveSignerTrust({ fingerprint: fp, ownFingerprint: 'bb'.repeat(32), atMs: null });
  const withHistory = await resolveSignerTrust({ fingerprint: fp, ownFingerprint: 'bb'.repeat(32), atMs: null, localHistory: { priorCaptures: 50, firstSeen: '2020-01-01T00:00:00Z' } });
  check('stranger stays unknown with or without local history', base.tier === 'unknown' && withHistory.tier === 'unknown');

  // 3. Verdict: a manifest whose soft binding matches the pixels' pHash does
  //    not rescue a hard-binding mismatch, and detached matching stays exact.
  const soi = new Uint8Array([0xff, 0xd8]);
  const app0 = new Uint8Array([0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 1, 1, 0, 0, 1, 0, 1, 0, 0]);
  const sos = new Uint8Array([0xff, 0xda, 0x00, 0x08, 1, 1, 0, 0, 0x3f, 0x00]);
  const scan = new Uint8Array(96);
  for (let i = 0; i < scan.length; i++) scan[i] = (i * 37 + 11) & 0xff;
  scan[50] = 0x11;
  const clean = concatBytes(soi, app0, sos, scan, new Uint8Array([0xff, 0xd9]));
  const priv = p256.utils.randomPrivateKey();
  const signDigest = async (d: Uint8Array) => p256.sign(d, priv, { lowS: true }).toDERRawBytes();
  const cert = await buildSelfSignedCert(p256.getPublicKey(priv, false), signDigest, new Date(Date.now() - 60_000));
  const phashHex = 'a1b2c3d4e5f60708';
  const segment = await buildC2paSegment(
    {
      appName: 'audit-vault-test', mime: 'image/jpeg', title: 't.jpg', instanceId: 'xmp:iid:' + 'ab'.repeat(16),
      telemetry: { note: 'phash test' }, signDigest, certChain: [cert], cleanFileSha256: sha256(clean), phashHex,
    },
    2,
  );
  const file = concatBytes(clean.subarray(0, 2), segment, clean.subarray(2));
  const tampered = new Uint8Array(file);
  tampered[tampered.length - 4] ^= 0x01; // one pixel byte: same pHash by construction (the hash is in the manifest)
  const store = extractC2paStore(tampered)!;
  const man = parseManifest(store.payload)!;
  const v = verifyManifest(tampered, man, { start: store.segmentStart, length: store.segmentLength });
  check('soft binding present and equal to the claimed pHash', man.softBinding?.alg === SOFT_BINDING_ALG_PHASH && man.softBinding.valueHex === phashHex && hammingDistanceHex(phashHex, man.softBinding.valueHex!) === 0);
  check('…yet the altered file fails the asset hash: the pHash rescues nothing', v.signatureValid === true && v.assetHashMatches === false);
  check('detached matching does not accept the altered media (exact only)', matchDetachedManifest(tampered, store.payload) === null);
}

// ---------------------------------------------------------------------------
console.log('\n— PIN lockout clock (lockoutPolicy) —');
{
  const wall = 1_800_000_000_000;
  let s = parseStoredLockout(null);
  for (let i = 0; i < 5; i++) s = stateAfterFailure(s, wall, 10_000);
  check('5th failure locks for 30 s', s.lockMs === BASE_LOCK_MS);
  check('monotonic: wall clock moved a day forward does not end the lock', remainingLockMs(s, wall + 86_400_000, 10_000 + 1_000).remainingMs === BASE_LOCK_MS - 1_000);
  check('monotonic: wall clock moved back does not lengthen it', remainingLockMs(s, wall - 86_400_000, 10_000 + 1_000).remainingMs === BASE_LOCK_MS - 1_000);
  const reboot = remainingLockMs(s, wall + 5_000, 2_000);
  check('reboot (monotonic went back): full window restarts, rebased record returned', reboot.remainingMs === BASE_LOCK_MS && reboot.rebased?.setMonoMs === 2_000);
  const noMono = stateAfterFailure(parseStoredLockout(null), wall, null);
  let t = noMono;
  for (let i = 0; i < 9; i++) t = stateAfterFailure(t, wall, null);
  check('ceiling is 5 minutes', t.lockMs === MAX_LOCK_MS);
  check('wall fallback: clock moved back never exceeds the duration', remainingLockMs(t, wall - 10 * 86_400_000, null).remainingMs === MAX_LOCK_MS);
  check('old {attempts, untilMs} records parse and clamp', remainingLockMs(parseStoredLockout(JSON.stringify({ attempts: 7, untilMs: wall + 10 * 86_400_000 })), wall, null).remainingMs === MAX_LOCK_MS);
  check('garbage record parses to zero', parseStoredLockout('{nope').attempts === 0);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log('AUDIT VAULT TESTS FAILED');
  process.exit(1);
}
console.log('ALL AUDIT VAULT TESTS PASSED');
