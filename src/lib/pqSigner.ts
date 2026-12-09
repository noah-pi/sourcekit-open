// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * The capture-side ML-DSA-65 signer, whatever holds the key.
 *
 * Two custodies sit behind one interface:
 *   - 'software'        a 32-byte seed in the keychain; the keypair is
 *                       derived in JS and @noble/post-quantum signs. Noble's
 *                       ML-DSA is not constant-time, so the secret is exposed
 *                       to timing side channels and to anything that can
 *                       read app memory.
 *   - 'secure-enclave'  an iOS 26+ CryptoKit SecureEnclave.MLDSA65 key. The
 *                       private key never exists outside the Enclave; only
 *                       an encrypted, device-bound blob is stored.
 *
 * Every signature this module hands out has been checked against
 * pq.ts's own pqVerify (noble, FIPS 204 context 'verify.app/pq-layer-v1')
 * before it is returned. For the Enclave path this is the whole
 * compatibility argument. Apple documents SecureEnclave.MLDSA65.PrivateKey
 * .signature(for:context:) (iOS 26), so the context needs no workaround;
 * what the documentation does not state is that the framing is pure FIPS
 * 204 (0 || len(ctx) || ctx || M), which is what noble checks. That is
 * UNVERIFIED here (no device in this environment). A signature that fails
 * the noble check is never committed, so an incompatibility shows up as a
 * software-custody record, not as a record whose PQ layer fails to verify.
 *
 * Pure: no native or storage imports, so the Node test suite exercises it.
 */

import { bytesToBase64, utf8ToBytes } from './bytes';
import { pqPublicBlock, pqSign, pqVerify, pqFingerprint, PQ_SIZES, type PqCaptureKey, type PqCustody, type PqPublicKeyBlock } from './pq';
import { payloadBytes } from './sign';
import type { AttestationRecord } from '../provenance/manifest';

/** One ML-DSA-65 signing key as the capture path sees it. */
export interface PqSigner {
  publicKey: Uint8Array;
  /** SHA-256 of the public key bytes, hex. */
  fingerprint: string;
  /** When this key was generated (UTC ISO-8601, device-reported). */
  enrolledAt: string;
  /** Committed verbatim into the record's pqKey block. */
  custody: PqCustody;
  /** ML-DSA-65 over `message` with the pq.ts context. Self-checked; throws on any failure. */
  sign(message: Uint8Array): Promise<Uint8Array>;
}

/** Signer over a software keypair (seed-derived). */
export function softwarePqSigner(key: PqCaptureKey): PqSigner {
  return {
    publicKey: key.publicKey,
    fingerprint: key.fingerprint,
    enrolledAt: key.enrolledAt,
    custody: 'software',
    sign: async (message) => {
      const sig = pqSign(key.secretKey, message);
      // Cheap insurance against a corrupted seed or memory fault: a
      // signature that does not verify is never committed.
      if (!pqVerify(key.publicKey, message, sig)) throw new Error('software ML-DSA signature failed its own verification');
      return sig;
    },
  };
}

/**
 * Signer over a hardware key reached through `nativeSign`. Every signature
 * is re-verified with noble before it is returned: the native call is
 * outside this process's view of the algorithm, and a mismatch must cost the
 * PQ layer, never produce one that fails for verifiers.
 */
export function enclavePqSigner(
  publicKey: Uint8Array,
  enrolledAt: string,
  nativeSign: (message: Uint8Array) => Uint8Array | Promise<Uint8Array>,
): PqSigner {
  if (publicKey.length !== PQ_SIZES.publicKey) throw new Error(`Enclave ML-DSA public key is ${publicKey.length} bytes, expected ${PQ_SIZES.publicKey}`);
  return {
    publicKey,
    fingerprint: pqFingerprint(publicKey),
    enrolledAt,
    custody: 'secure-enclave',
    sign: async (message) => {
      const sig = await nativeSign(message);
      if (!pqVerify(publicKey, message, sig)) {
        throw new Error('Secure Enclave ML-DSA signature does not verify under the FIPS 204 context the verifier uses');
      }
      return sig;
    },
  };
}

/** Fixed probe message for the enrollment interop test. Never a payload shape. */
export const PQ_ENROLLMENT_PROBE = utf8ToBytes('verify.app/pq-enclave-enrollment-probe-v1');

/**
 * Enrollment-time interop test for a hardware key: one signature over a fixed
 * probe, checked with noble. Returns null on success, else the reason. The
 * key store discards an Enclave key that fails this and stays on software
 * custody, so a CryptoKit/noble disagreement can never reach a record.
 */
export async function pqEnrollmentSelfTest(signer: PqSigner): Promise<string | null> {
  try {
    await signer.sign(PQ_ENROLLMENT_PROBE);
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

/** The pqKey block committed into the signed payload, custody included. */
export function pqBlockFor(signer: PqSigner): PqPublicKeyBlock {
  return pqPublicBlock(signer.publicKey, signer.enrolledAt, signer.custody);
}

/**
 * Signs `record`'s canonical payload with the PQ key BEFORE the classical
 * signature exists, so a failure can still be answered honestly: the
 * committed pqKey is removed from the record (it becomes a plain
 * classical-only record) instead of shipping a committed key with no
 * signature, which verifiers would read as a stripped layer.
 *
 * Call this after the last mutation of the record and before the classical
 * signature (and before any guard that snapshots payloadBytes). Returns the
 * base64 signature to attach with withPqSignature, or null.
 */
export async function pqSignRecordOrDrop(
  record: AttestationRecord,
  pq: PqSigner | null | undefined,
  onDrop?: (reason: string) => void,
): Promise<string | null> {
  if (!pq || !record.pqKey) return null;
  try {
    if (record.pqKey.fingerprint !== pq.fingerprint || record.pqKey.custody !== pq.custody) {
      throw new Error('committed pqKey does not describe the signer');
    }
    const sig = await pq.sign(payloadBytes(record));
    return bytesToBase64(sig);
  } catch (e) {
    record.pqKey = null;
    onDrop?.(e instanceof Error ? e.message : String(e));
    return null;
  }
}

/** Attaches a signature from pqSignRecordOrDrop to the classically signed record. */
export function withPqSignature(signed: AttestationRecord, pqSignature: string | null): AttestationRecord {
  return pqSignature ? { ...signed, pqSignature } : signed;
}

/**
 * Which PQ key a capture signs with. Assignment captures use the
 * assignment's own key — never the device key, which would re-link
 * captures assignment mode exists to keep unlinkable. Null when the
 * relevant key is unavailable: the capture is then classical-only.
 */
export function selectCapturePqSigner(
  assignmentLabel: string | null,
  devicePq: PqSigner | null,
  assignmentPq: PqSigner | null,
): PqSigner | null {
  return assignmentLabel ? assignmentPq : devicePq;
}
