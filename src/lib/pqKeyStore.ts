// Source Kit 0.1.0 — ML-DSA-65 key custody
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * ML-DSA-65 key custody for the device's post-quantum record layer.
 *
 * Preference order, decided once per launch (cached):
 *   1. Secure Enclave (iOS 26+, native build with PqEnclaveKey.swift): a
 *      CryptoKit SecureEnclave.MLDSA65 key. The private key never exists in
 *      app memory; the keychain holds only its device-bound encrypted blob.
 *      Committed as custody 'secure-enclave'.
 *   2. Software: a 32-byte seed in SecureStore, keypair derived on demand
 *      (the 4032-byte secret key exceeds the keychain's per-item limit), and
 *      @noble/post-quantum signs in JS — not constant-time. Committed as
 *      custody 'software'. Used on older iOS, older native builds, Android,
 *      Expo Go, and whenever the Enclave key fails its enrollment check.
 *
 * Re-enrollment is a NEW PQ identity. Moving to the Enclave key, or
 * replacing a lost one, gives a new public key, a new fingerprint and a new
 * enrolledAt. Nothing carries the old key forward; past records keep
 * verifying under the key committed inside them. The enrollment records the
 * fingerprint it replaced (`replaced`), so Settings can say so in words.
 * When the Enclave key enrolls, the software seed is deleted: an extractable
 * key that is no longer used is only a liability.
 *
 * A storage read that FAILS (device locked, keychain busy) is not "absent".
 * It throws, the capture seals classical-only this once, and nothing is
 * re-enrolled: treating a transient failure as a lost key would churn the
 * PQ identity every time a seal ran behind a locked screen.
 *
 * Only an interop failure is remembered as a refusal: an Enclave key whose
 * probe signature does not verify under noble with the record context. That
 * outcome is deterministic per OS build, so enrollment is retried only after
 * an OS update. Other enrollment errors are retried at the next launch.
 *
 * The PQ key signs alongside the P-256 device key and gates nothing. It
 * rotates and is destroyed with the device key (deviceKey.ts calls
 * deletePqKey), so a rotated or erased device identity is not re-linked by a
 * surviving PQ fingerprint. De-identified copies carry no PQ layer, and
 * assignment captures use their own per-assignment PQ key
 * (assignmentKeys.ts); the seal queue enforces that.
 */

import { Platform } from 'react-native';
import * as SecureStore from 'expo-secure-store';
import { randomBytes } from '@noble/hashes/utils';
import { bytesToBase64, base64ToBytes } from './bytes';
import { pqFingerprint, pqKeyPairFromSeed, type PqCaptureKey, type PqCustody } from './pq';
import { enclavePqSigner, pqEnrollmentSelfTest, softwarePqSigner, type PqSigner } from './pqSigner';
import {
  enclavePqAvailable,
  enclavePqDeleteKey,
  enclavePqGenerateKey,
  enclavePqReadPublicKey,
  enclavePqSign,
  type EnclavePqKeyRead,
} from './enclave';

const STORE_KEY = 'verify_pq_seed_v1';
const ENCLAVE_STATE_KEY = 'verify_pq_enclave_v1';
const ENCLAVE_REFUSED_KEY = 'verify_pq_enclave_refused_v1';
/** This device only, unlocked only — same protection class as the vault keys. */
const OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

interface EnclaveState {
  v: 1;
  fingerprint: string;
  enrolledAt: string;
  /** The PQ identity this enrollment replaced, if any. */
  replaced?: { fingerprint: string; custody: PqCustody } | null;
}
interface RefusedState { v: 1; reason: string; os: string; at: string }

/** What the key store needs from the platform. Injected so the logic is testable in Node. */
export interface PqKeyStoreDeps {
  /** Keychain. `get` resolves null when absent and THROWS when the store cannot answer. */
  kv: {
    get(key: string): Promise<string | null>;
    set(key: string, value: string): Promise<void>;
    del(key: string): Promise<void>;
  };
  enclave: {
    available(): boolean;
    read(): EnclavePqKeyRead;
    generate(): Uint8Array;
    sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>;
    delete(): void;
  };
  os(): string;
  now(): string;
  seed(): Uint8Array;
}

export interface PqEnrollmentInfo {
  fingerprint: string;
  enrolledAt: string;
  custody: PqCustody;
  /** The identity this one replaced at a one-time re-enrollment (e.g. software → Secure Enclave). */
  replaced: { fingerprint: string; custody: PqCustody } | null;
}

export interface PqKeyStore {
  getOrCreate(): Promise<PqSigner>;
  info(): Promise<PqEnrollmentInfo | null>;
  refusal(): Promise<{ reason: string; at: string } | null>;
  forget(): void;
  deleteAll(): Promise<void>;
}

export function createPqKeyStore(deps: PqKeyStoreDeps): PqKeyStore {
  let cached: PqSigner | null = null;
  let inflight: Promise<PqSigner> | null = null;

  /** Parsed JSON, null when absent or unparseable. Throws when the store cannot answer. */
  async function readJson<T>(key: string): Promise<T | null> {
    const raw = await deps.kv.get(key);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  }

  async function readSoftware(): Promise<PqCaptureKey | null> {
    const parsed = await readJson<{ v?: number; seed?: string; enrolledAt?: string }>(STORE_KEY);
    if (!parsed || parsed.v !== 1 || typeof parsed.seed !== 'string' || typeof parsed.enrolledAt !== 'string') return null;
    try {
      return { ...pqKeyPairFromSeed(base64ToBytes(parsed.seed)), enrolledAt: parsed.enrolledAt };
    } catch {
      return null;
    }
  }

  async function createSoftware(): Promise<PqCaptureKey> {
    const seed = deps.seed();
    const enrolledAt = deps.now();
    const kp = pqKeyPairFromSeed(seed);
    await deps.kv.set(STORE_KEY, JSON.stringify({ v: 1, seed: bytesToBase64(seed), enrolledAt }));
    return { ...kp, enrolledAt };
  }

  /**
   * The enrolled Enclave key: a signer, 'lost' when the state names a key the
   * Enclave no longer holds, 'absent' when nothing was ever enrolled. Throws
   * when either store cannot answer.
   */
  async function readEnclave(): Promise<PqSigner | 'lost' | 'absent'> {
    const state = await readJson<EnclaveState>(ENCLAVE_STATE_KEY);
    if (!state || state.v !== 1) return 'absent';
    const read = deps.enclave.read();
    if (read.kind === 'error') throw new Error(`Secure Enclave ML-DSA key unreadable: ${read.reason}`);
    if (read.kind === 'none' || pqFingerprint(read.publicKey) !== state.fingerprint) return 'lost';
    return enclavePqSigner(read.publicKey, state.enrolledAt, deps.enclave.sign);
  }

  /**
   * Creates a fresh Enclave key and checks it with one probe signature under
   * noble. Null when the platform refuses or the probe fails (the key is then
   * deleted; a probe failure is remembered for this OS version).
   */
  async function enrollEnclave(replaced: PqEnrollmentInfo['replaced']): Promise<PqSigner | null> {
    let signer: PqSigner;
    try {
      const pub = deps.enclave.generate();
      signer = enclavePqSigner(pub, deps.now(), deps.enclave.sign);
    } catch {
      // Not remembered: retried at the next launch.
      return null;
    }
    const failure = await pqEnrollmentSelfTest(signer);
    if (failure) {
      deps.enclave.delete();
      const refused: RefusedState = { v: 1, reason: failure.slice(0, 300), os: deps.os(), at: deps.now() };
      await deps.kv.set(ENCLAVE_REFUSED_KEY, JSON.stringify(refused)).catch(() => {});
      return null;
    }
    const state: EnclaveState = { v: 1, fingerprint: signer.fingerprint, enrolledAt: signer.enrolledAt, replaced };
    await deps.kv.set(ENCLAVE_STATE_KEY, JSON.stringify(state));
    await deps.kv.del(ENCLAVE_REFUSED_KEY).catch(() => {});
    // The hardware key replaces the software seed; see the header.
    await deps.kv.del(STORE_KEY).catch(() => {});
    return signer;
  }

  async function resolve(): Promise<PqSigner> {
    if (deps.enclave.available()) {
      const current = await readEnclave();
      if (typeof current === 'object') return current;
      const refused = await readJson<RefusedState>(ENCLAVE_REFUSED_KEY);
      if (!(refused && refused.os === deps.os())) {
        let replaced: PqEnrollmentInfo['replaced'] = null;
        if (current === 'lost') {
          const prior = await readJson<EnclaveState>(ENCLAVE_STATE_KEY);
          replaced = prior ? { fingerprint: prior.fingerprint, custody: 'secure-enclave' } : null;
        } else {
          const sw = await readSoftware();
          replaced = sw ? { fingerprint: sw.fingerprint, custody: 'software' } : null;
        }
        const enrolled = await enrollEnclave(replaced);
        if (enrolled) return enrolled;
      }
    }
    const software = (await readSoftware()) ?? (await createSoftware());
    return softwarePqSigner(software);
  }

  return {
    async getOrCreate() {
      if (cached) return cached;
      if (!inflight) {
        inflight = resolve().then(
          (s) => { cached = s; inflight = null; return s; },
          (e) => { inflight = null; throw e; },
        );
      }
      return inflight;
    },
    async info() {
      if (deps.enclave.available()) {
        const state = await readJson<EnclaveState>(ENCLAVE_STATE_KEY);
        const read = state ? deps.enclave.read() : null;
        if (state && read?.kind === 'key' && pqFingerprint(read.publicKey) === state.fingerprint) {
          return { fingerprint: state.fingerprint, enrolledAt: state.enrolledAt, custody: 'secure-enclave', replaced: state.replaced ?? null };
        }
      }
      const software = await readSoftware();
      return software ? { fingerprint: software.fingerprint, enrolledAt: software.enrolledAt, custody: 'software', replaced: null } : null;
    },
    async refusal() {
      const refused = await readJson<RefusedState>(ENCLAVE_REFUSED_KEY).catch(() => null);
      return refused ? { reason: refused.reason, at: refused.at } : null;
    },
    forget() {
      cached = null;
    },
    async deleteAll() {
      cached = null;
      inflight = null;
      deps.enclave.delete();
      await deps.kv.del(ENCLAVE_STATE_KEY).catch(() => {});
      await deps.kv.del(STORE_KEY).catch(() => {});
    },
  };
}

const store = createPqKeyStore({
  kv: {
    get: (k) => SecureStore.getItemAsync(k, OPTIONS),
    set: (k, v) => SecureStore.setItemAsync(k, v, OPTIONS),
    del: (k) => SecureStore.deleteItemAsync(k, OPTIONS),
  },
  enclave: {
    available: enclavePqAvailable,
    read: enclavePqReadPublicKey,
    generate: enclavePqGenerateKey,
    sign: enclavePqSign,
    delete: enclavePqDeleteKey,
  },
  os: () => `${Platform.OS} ${String(Platform.Version)}`,
  now: () => new Date().toISOString(),
  seed: () => randomBytes(32),
});

/**
 * This device's PQ signer, enrolling a key on first use. `custody` says which
 * kind it is and is committed into every pqKey block; `enrolledAt` is set
 * once at generation and is device-reported. Rejects when storage cannot
 * answer (the capture then seals classical-only).
 */
export function getOrCreatePqKey(): Promise<PqSigner> {
  return store.getOrCreate();
}

/** Display info without generating anything — null when not yet enrolled. */
export async function pqEnrollmentInfo(): Promise<PqEnrollmentInfo | null> {
  return store.info().catch(() => null);
}

/**
 * Why the PQ key is software on a device that could hold it in the Enclave,
 * for the Settings disclosure. Null when no refusal is on record.
 */
export function pqEnclaveRefusal(): Promise<{ reason: string; at: string } | null> {
  return store.refusal();
}

/** Drops the memoized key (app lock). Stored keys stay. */
export function forgetPqKey(): void {
  store.forget();
}

/**
 * Destroys every stored PQ key. Called when the device signing identity is
 * rotated or erased: a PQ fingerprint that outlived the P-256 key would link
 * captures made before and after the rotation. The next capture enrolls a
 * fresh key (new fingerprint, new enrolledAt).
 */
export function deletePqKey(): Promise<void> {
  return store.deleteAll();
}

/**
 * One plain sentence about the device's PQ key for Settings, or null when
 * none is enrolled yet.
 */
export function pqKeyStatusLine(info: PqEnrollmentInfo | null, refusal: { reason: string } | null): string | null {
  if (!info) return null;
  const fp = info.fingerprint.slice(0, 16);
  if (info.custody === 'secure-enclave') {
    const moved = info.replaced
      ? ` It replaced the earlier post-quantum key ${info.replaced.fingerprint.slice(0, 16)}…, so captures from ${info.enrolledAt.slice(0, 10)} on carry a new post-quantum fingerprint; earlier captures keep verifying under the old one.`
      : '';
    return `Post-quantum key ${fp}… is held in the Secure Enclave.${moved}`;
  }
  return refusal
    ? `Post-quantum key ${fp}… is a software key: this iOS version's Secure Enclave key did not pass its check.`
    : `Post-quantum key ${fp}… is a software key.`;
}

/**
 * True when a published listing (the website credential's pqFingerprint)
 * names a PQ key other than this device's current one: after a
 * re-enrollment or rotation, readers holding captures to that listing would
 * see new captures as signed by an unlisted key.
 */
export function pqListingStale(currentFingerprint: string | null, listedFingerprint: string | null | undefined): boolean {
  return !!currentFingerprint && !!listedFingerprint && listedFingerprint.toLowerCase() !== currentFingerprint.toLowerCase();
}

export const PQ_LISTING_STALE =
  'Your website lists an earlier post-quantum key for this iPhone. Publish the document again so new captures match it.';
