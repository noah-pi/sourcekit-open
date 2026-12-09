// Source Kit 0.1.0 — bridge to the native Secure Enclave module
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Bridge to the native Secure Enclave module (modules/secure-enclave).
 * Absent on web, Expo Go, Android, or old builds — callers must check
 * `enclaveAvailable()` and fall back to the software signer.
 */

import { Platform } from 'react-native';
import { requireNativeModule } from 'expo-modules-core';
import { base64ToBytes, bytesToBase64, utf8ToBytes } from './bytes';
import { PQ_CONTEXT_LABEL } from './pq';

/**
 * The Keychain application tags of the two enclave keys, exactly as
 * SecureEnclaveModule.swift (the owner of these literals) writes them —
 * `keyTag` / `bioKeyTag` there. The SDK signing path (c2pa-swift) queries
 * the keychain by tag, so the tag has to be nameable on this side of the
 * bridge: a signer that can't name its key would let the SDK fall back to
 * its default tag and sign with the WRONG key (0.20.1 audit, Patch 2).
 */
export const ENCLAVE_KEY_TAG = 'com.verify.camera.signing-key';
export const ENCLAVE_BIO_KEY_TAG = 'com.verify.camera.signing-key-bio';

interface SecureEnclaveNative {
  isAvailable(): boolean;
  /** base64 65-byte uncompressed point, or null when no key exists. */
  getPublicKey(): string | null;
  /** Creates the Enclave key if needed; returns base64 public key. */
  generateKey(): string;
  /** ECDSA over a 32-byte digest; returns DER signature base64. */
  sign(digestBase64: string): string;
  deleteKey(): void;
  /** Biometric-bound key: every capture requires Face ID/Touch ID. */
  getBioPublicKey(): string | null;
  generateBioKey(): string;
  signBio(digestBase64: string): string;
  deleteBioKey(): void;
  /**
   * Native seal: SHA-256(payload) AND the Enclave signature in
   * one native call — the payload is never hashed in JS. Returns DER base64.
   */
  seal(payloadBase64: string): string;
  /**
   * Biometric seal: ONE Face ID/Touch ID evaluation, then every payload is
   * signed with that freshly evaluated context, which is invalidated before
   * the call returns. Per-use evaluation — there is no reusable session.
   */
  sealBio(payloadsBase64: string[], reason: string): Promise<string[]>;
  /**
   * 0.20.5: ONE biometric evaluation vaulted for 30 s (SealContextVault) so
   * the c2pa-swift arm's COSE signature rides the same scan as the record
   * signature. sealBio calls made while a hold is live are covered by it.
   */
  sealBioHold(reason: string): Promise<boolean>;
  /** Releases + invalidates the held context. Safe when empty. */
  sealBioRelease(): void;
  /** Active runtime-instrumentation findings. */
  deviceIntegrity(): { debuggerAttached: boolean; injectedLibraries: string[] };
  /*
   * Secure Enclave ML-DSA-65 (CryptoKit SecureEnclave.MLDSA65, iOS 26+).
   * Optional: absent on native builds that predate them, and the native side
   * reports unavailable below iOS 26 or when built with an older SDK.
   */
  /** True when this OS and build can create an Enclave ML-DSA-65 key. */
  pqIsAvailable?(): boolean;
  /** base64 1952-byte FIPS 204 public key, or null when no key exists. Throws on a keychain error. */
  pqGetPublicKey?(): string | null;
  /** Creates a fresh Enclave ML-DSA-65 key (replacing any stored blob); returns base64 public key. */
  pqGenerateKey?(): string;
  /** ML-DSA-65 signature (base64) over the message; the context must be the record layer's. */
  pqSign?(messageBase64: string, contextBase64: string): string;
  /** Deletes the stored key blob (the Enclave key is unrecoverable after). */
  pqDeleteKey?(): void;
}

let native: SecureEnclaveNative | null = null;
try {
  if (Platform.OS === 'ios') {
    native = requireNativeModule<SecureEnclaveNative>('SecureEnclave');
  }
} catch {
  native = null;
}

export function enclaveAvailable(): boolean {
  try {
    return native !== null && native.isAvailable();
  } catch {
    return false;
  }
}

export function enclaveGetPublicKey(): Uint8Array | null {
  if (!native) return null;
  const b64 = native.getPublicKey();
  return b64 ? base64ToBytes(b64) : null;
}

export function enclaveGenerateKey(): Uint8Array {
  if (!native) throw new Error('Secure Enclave module unavailable');
  return base64ToBytes(native.generateKey());
}

/** Signs a 32-byte digest inside the Secure Enclave. Returns the DER signature. */
export function enclaveSignDigest(digest: Uint8Array): Uint8Array {
  if (!native) throw new Error('Secure Enclave module unavailable');
  return base64ToBytes(native.sign(bytesToBase64(digest)));
}

export function enclaveDeleteKey(): void {
  native?.deleteKey();
}

export function enclaveBioGetPublicKey(): Uint8Array | null {
  if (!native) return null;
  const b64 = native.getBioPublicKey();
  return b64 ? base64ToBytes(b64) : null;
}

export function enclaveBioGenerateKey(): Uint8Array {
  if (!native) throw new Error('Secure Enclave module unavailable');
  return base64ToBytes(native.generateBioKey());
}

/** Signs inside the Enclave behind a Face ID/Touch ID prompt. Returns DER. */
export function enclaveBioSignDigest(digest: Uint8Array): Uint8Array {
  if (!native) throw new Error('Secure Enclave module unavailable');
  return base64ToBytes(native.signBio(bytesToBase64(digest)));
}

export function enclaveBioDeleteKey(): void {
  native?.deleteBioKey();
}

/**
 * Native seal: SHA-256 + Enclave signature in one native
 * call — the payload is hashed inside the native module, never in JS, which
 * narrows the runtime-instrumentation hook surface. Returns the DER
 * signature. Falls back to null on old native builds so callers can use the
 * JS digest path.
 */
export function enclaveSeal(payload: Uint8Array): Uint8Array | null {
  if (!native || typeof native.seal !== 'function') return null;
  return base64ToBytes(native.seal(bytesToBase64(payload)));
}

/**
 * Biometric native seal: ONE Face ID/Touch ID evaluation covers exactly the
 * payloads in this call; the authenticated context is invalidated natively
 * before the call returns — per-use evaluation, no reusable session (a
 * reusable primed window would let a runtime-instrumented process mint
 * extra signatures silently inside the window). Null on old native builds.
 */
export async function enclaveSealBio(payloads: Uint8Array[], reason: string): Promise<Uint8Array[] | null> {
  if (!native || typeof native.sealBio !== 'function') return null;
  const sigs = await native.sealBio(payloads.map(bytesToBase64), reason);
  return sigs.map(base64ToBytes);
}

/**
 * 0.20.5 biometric hold: evaluates Face ID/Touch ID ONCE and vaults the
 * LAContext natively (30 s TTL, tag-scoped to the bio key). While held,
 * enclaveSealBio AND the c2pa-swift arm (useHeldBioContext) sign without
 * re-prompting. Returns false on old native builds — callers then skip the
 * SDK arm and let the hand-rolled path prompt as before.
 */
export async function enclaveSealBioHold(reason: string): Promise<boolean> {
  if (!native || typeof native.sealBioHold !== 'function') return false;
  await native.sealBioHold(reason);
  return true;
}

/** Releases the held context (invalidated natively). Null-safe on old builds. */
export function enclaveSealBioRelease(): void {
  if (!native || typeof native.sealBioRelease !== 'function') return;
  native.sealBioRelease();
}

/** Active runtime-instrumentation findings; null when the module is absent/old. */
export function enclaveDeviceIntegrity(): { debuggerAttached: boolean; injectedLibraries: string[] } | null {
  if (!native || typeof native.deviceIntegrity !== 'function') return null;
  try {
    return native.deviceIntegrity();
  } catch {
    return null;
  }
}

/** What the native side reports about the Enclave ML-DSA key. */
export type EnclavePqKeyRead =
  | { kind: 'key'; publicKey: Uint8Array }
  /** No key blob is stored. */
  | { kind: 'none' }
  /** The keychain or the Enclave could not answer (device locked, transient). Not "absent". */
  | { kind: 'error'; reason: string };

/** True when an Enclave-held ML-DSA-65 key can be used (iOS 26+, new native build). */
export function enclavePqAvailable(): boolean {
  try {
    return native !== null && typeof native.pqIsAvailable === 'function' && native.pqIsAvailable();
  } catch {
    return false;
  }
}

/**
 * The Enclave ML-DSA-65 public key. A keychain failure is reported as
 * 'error', never as 'none': the key store treats 'none' as a lost key and
 * enrolls a new identity, which a locked device must not trigger.
 */
export function enclavePqReadPublicKey(): EnclavePqKeyRead {
  if (!native || typeof native.pqGetPublicKey !== 'function') return { kind: 'error', reason: 'Enclave ML-DSA unavailable on this build' };
  try {
    const b64 = native.pqGetPublicKey();
    return b64 ? { kind: 'key', publicKey: base64ToBytes(b64) } : { kind: 'none' };
  } catch (e) {
    return { kind: 'error', reason: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Creates a FRESH Enclave ML-DSA-65 key, replacing any stored blob, and
 * returns its public key. Throws when unsupported.
 */
export function enclavePqGenerateKey(): Uint8Array {
  if (!native || typeof native.pqGenerateKey !== 'function') throw new Error('Enclave ML-DSA unavailable on this build');
  return base64ToBytes(native.pqGenerateKey());
}

/**
 * Enclave ML-DSA-65 signature over `message` under the record layer's
 * FIPS 204 context (pq.ts PQ_CONTEXT_LABEL; the native side refuses any
 * other context). Every result is re-verified with noble by pqSigner.ts.
 */
export function enclavePqSign(message: Uint8Array): Uint8Array {
  if (!native || typeof native.pqSign !== 'function') throw new Error('Enclave ML-DSA unavailable on this build');
  return base64ToBytes(native.pqSign(bytesToBase64(message), bytesToBase64(utf8ToBytes(PQ_CONTEXT_LABEL))));
}

export function enclavePqDeleteKey(): void {
  try {
    if (native && typeof native.pqDeleteKey === 'function') native.pqDeleteKey();
  } catch { /* absent */ }
}
