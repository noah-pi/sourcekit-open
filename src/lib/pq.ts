// Source Kit 0.1.0 — post-quantum dual-signature layer
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Post-quantum dual-signature layer: ML-DSA-65 (FIPS 204) alongside ES256.
 *
 * record.pqSignature covers the same canonical payload as the ECDSA
 * signature, and the PQ public key is committed inside that payload as
 * record.pqKey: stripping the signature is detectable, and stripping the key
 * breaks the classical signature. The key is software by default; the block
 * says which custody it is, and displays repeat what it says.
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToBase64, base64ToBytes, bytesToHex, bytesToUtf8, hexToBytes, utf8ToBytes } from './bytes';
import { readTlv } from './x509';

export const PQ_ALG = 'ML-DSA-65';
/**
 * Where the ML-DSA private key lives. 'software' is a keychain seed with
 * signing in JS (older iOS, Android, assignment keys, and any device whose
 * Enclave key failed its enrollment check). 'secure-enclave' is a CryptoKit
 * SecureEnclave.MLDSA65 key (iOS 26+; pqKeyStore.ts). The block commits
 * whichever it is, inside the signed payload, so the label cannot be
 * upgraded after signing. A verifier repeats the committed value and never
 * infers custody from anything else.
 */
export type PqCustody = 'software' | 'secure-enclave';
/** Default custody: the fallback, and what a block from before custody existed reads as. */
export const PQ_CUSTODY: PqCustody = 'software';
const PQ_CUSTODIES: readonly PqCustody[] = ['software', 'secure-enclave'];

/** Plain words for a custody value, for every surface that shows the layer. */
export function pqCustodyLabel(custody: PqCustody): string {
  return custody === 'secure-enclave' ? 'hardware key (Secure Enclave)' : 'software key';
}

/** ML-DSA-65 (FIPS 204) byte sizes — pinned by the test suite. */
export const PQ_SIZES = { publicKey: 1952, secretKey: 4032, signature: 3309 } as const;

/**
 * FIPS 204 context string, domain-separating these signatures. Never change
 * it: every record ever signed verifies under it. The Secure Enclave path
 * passes the same bytes to CryptoKit's signature(for:context:) and every
 * Enclave signature is re-verified here before use (pqSigner.ts), so a
 * framing mismatch costs the hardware custody, never a record. If a future
 * signer could not produce this framing, it would need a NEW context
 * (pq-layer-v2) declared inside the signed payload; v1 records keep
 * verifying under v1, and nothing is ever tried under both.
 */
export const PQ_CONTEXT_LABEL = 'verify.app/pq-layer-v1';
const PQ_CONTEXT = utf8ToBytes(PQ_CONTEXT_LABEL);

/** PQ public-key block, committed inside the signed payload. */
export interface PqPublicKeyBlock {
  alg: typeof PQ_ALG;
  custody: PqCustody;
  /** 1952-byte ML-DSA-65 public key, base64. */
  publicKey: string;
  /** SHA-256 of the public key bytes, hex. */
  fingerprint: string;
  /** When this device generated its PQ key (UTC ISO-8601, device-reported). */
  enrolledAt: string;
}

export interface PqKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  /** SHA-256 of the public key bytes, hex. */
  fingerprint: string;
}

/** Capture-side PQ inputs. The secret key never leaves the device; `enrolledAt` is device-reported. */
export interface PqCaptureKey {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
  fingerprint: string;
  enrolledAt: string;
}

/** Adapter for the C2PA claim signer slot — signs the COSE Sig_structure. */
export function pqClaimSigner(pq: PqCaptureKey): { publicKey: Uint8Array; fingerprint: string; sign: (message: Uint8Array) => Uint8Array } {
  return { publicKey: pq.publicKey, fingerprint: pq.fingerprint, sign: (message) => pqSign(pq.secretKey, message) };
}

export function pqFingerprint(publicKey: Uint8Array): string {
  return bytesToHex(sha256(publicKey));
}

/** Fresh ML-DSA-65 keypair. Requires a CSPRNG (app installs the polyfill; Node has crypto). */
export function generatePqKeyPair(): PqKeyPair {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  return { publicKey: new Uint8Array(publicKey), secretKey: new Uint8Array(secretKey), fingerprint: pqFingerprint(new Uint8Array(publicKey)) };
}

/**
 * Deterministic keypair from a 32-byte seed. Seeds are stored instead of the
 * 4032-byte secret key, which exceeds the keychain's per-item limit. Losing
 * the seed loses the key; there is no recovery path.
 */
export function pqKeyPairFromSeed(seed: Uint8Array): PqKeyPair {
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { publicKey: new Uint8Array(publicKey), secretKey: new Uint8Array(secretKey), fingerprint: pqFingerprint(new Uint8Array(publicKey)) };
}

/** Reconstruct the public half from a stored secret key (ML-DSA secret keys embed it). */
export function pqPublicKeyFromSecret(secretKey: Uint8Array): Uint8Array {
  return new Uint8Array(ml_dsa65.getPublicKey(secretKey));
}

/** The block committed into signed payloads. */
export function pqPublicBlock(publicKey: Uint8Array, enrolledAt: string, custody: PqCustody = PQ_CUSTODY): PqPublicKeyBlock {
  return {
    alg: PQ_ALG,
    custody,
    publicKey: bytesToBase64(publicKey),
    fingerprint: pqFingerprint(publicKey),
    enrolledAt,
  };
}

/** Parse and shape-check a committed block. Null on anything malformed. */
export function pqPublicBlockFrom(x: unknown): { publicKey: Uint8Array; fingerprint: string; enrolledAt: string; custody: PqCustody } | null {
  if (typeof x !== 'object' || x === null) return null;
  const b = x as Record<string, unknown>;
  if (b.alg !== PQ_ALG || !PQ_CUSTODIES.includes(b.custody as PqCustody) || typeof b.publicKey !== 'string' || typeof b.fingerprint !== 'string') return null;
  try {
    const publicKey = base64ToBytes(b.publicKey);
    if (publicKey.length !== PQ_SIZES.publicKey) return null;
    return { publicKey, fingerprint: b.fingerprint, enrolledAt: typeof b.enrolledAt === 'string' ? b.enrolledAt : '', custody: b.custody as PqCustody };
  } catch {
    return null;
  }
}

/** ML-DSA-65 signature over the message (3309 bytes). */
export function pqSign(secretKey: Uint8Array, message: Uint8Array): Uint8Array {
  return new Uint8Array(ml_dsa65.sign(message, secretKey, { context: PQ_CONTEXT }));
}

/** Boolean verification. Never throws; malformed input is invalid. */
export function pqVerify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    if (publicKey.length !== PQ_SIZES.publicKey || signature.length !== PQ_SIZES.signature) return false;
    return ml_dsa65.verify(signature, message, publicKey, { context: PQ_CONTEXT });
  } catch {
    return false;
  }
}

/** PQ layer check, for display. `keyCommitted` is the strip detector. */
export interface PqLayerCheck {
  present: boolean;
  /** PQ public key was committed inside the signed payload. */
  keyCommitted: boolean;
  /** Embedded/committed public key matches its stated fingerprint. */
  keyFingerprintMatches: boolean;
  /** The ML-DSA signature itself verified. */
  signatureValid: boolean;
  custody: PqCustody;
}

/**
 * The post-quantum layer of one file, as a reader is told about it.
 *
 * The classical verdict never reads this. A PQ failure that flipped INTACT
 * would let anyone who can write bytes outside the classical signature turn
 * a genuine file red, so the layer is evidence shown beside the verdict,
 * never an input to it.
 *
 *   verified   every PQ layer carried verifies against the committed key
 *   stripped   a key is committed inside the signed payload and its
 *              signature is gone. The commitment cannot be removed without
 *              breaking the classical signature, so the file was altered
 *              after signing (or, past a P-256 break, forged without the
 *              PQ key)
 *   invalid    a signature is carried for a committed key and does not
 *              verify: the same evidence, by replacement instead of removal
 *   unbound    a PQ signature with no committed key to check it against.
 *              It proves nothing either way; stated, never weighed
 *   absent     no PQ layer at all. `expected` says whether this kind of
 *              record is one Source Kit always signs post-quantum, from
 *              facts inside the signed record only
 */
export type PqStatus =
  | { state: 'verified'; layers: PqLayerName[]; fingerprint: string; custody: PqCustody }
  | { state: 'stripped'; layers: PqLayerName[]; fingerprint: string | null }
  | { state: 'invalid'; layers: PqLayerName[]; fingerprint: string | null }
  | { state: 'unbound'; layers: PqLayerName[] }
  | { state: 'absent'; expected: boolean; why: string };

export type PqLayerName = 'claim' | 'record';

/**
 * The first build that signs every ordinary capture post-quantum, per the
 * verifier's own disclosure ("capture predates 0.10.0"). This repository's
 * history begins at 0.23.2, so the number is carried from that line rather
 * than re-derived from a commit; it only decides between two neutral
 * sentences, never a tamper finding.
 */
export const PQ_ALWAYS_SINCE_VERSION = '0.10.0';

/** Semver-ish compare on the numeric core; a suffix is ignored. Null when unreadable. */
export function compareAppVersion(a: string, b: string): number | null {
  const parse = (v: string): number[] | null => {
    const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v.trim());
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
  };
  const x = parse(a);
  const y = parse(b);
  if (!x || !y) return null;
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

// ---------------------------------------------------------------------------
// X.509 binding: an issuer states which PQ key signs beside a P-256 leaf
// ---------------------------------------------------------------------------

/**
 * Source Kit PQ key binding, a UUID-arc OID (ITU-T X.667: 2.25.<uuid>), which
 * needs no registration and collides with nothing:
 *   uuid 5f1c0a3e-8b7d-4c2a-9e61-3d4b2a7c9f10
 *
 *   SourceKitPqKey ::= SEQUENCE {
 *     algorithm    UTF8String,     -- "ML-DSA-65"
 *     fingerprint  OCTET STRING    -- SHA-256 of the ML-DSA public key (32 bytes)
 *   }
 *
 * Always NON-critical: a verifier that does not know it must still accept
 * the certificate (x509.ts itself rejects unknown critical extensions).
 */
export const OID_SOURCEKIT_PQ_KEY = '2.25.126422251691017987279200907608287125264';
const OID_SOURCEKIT_PQ_KEY_HEX = '6981be9c858fd1b7eab0d59eb0cfa9b2d3f2be10';
const PQ_EXT_ALG = PQ_ALG;

/**
 * The ML-DSA fingerprint a certificate binds, lowercase hex, or null when it
 * carries none. A malformed extension, a critical one, or another algorithm
 * also reads as null: an extension this reader cannot interpret is not a
 * binding, and turning it into a demand would let a broken certificate make
 * every genuine capture read as downgraded.
 */
export function pqFingerprintFromCertExtensions(
  extensions: ReadonlyMap<string, { critical: boolean; value: Uint8Array }>,
): string | null {
  try {
    const ext = extensions.get(OID_SOURCEKIT_PQ_KEY_HEX);
    if (!ext || ext.critical) return null;
    const seq = readTlv(ext.value, 0);
    if (seq.tag !== 0x30 || seq.next !== ext.value.length) return null;
    const alg = readTlv(seq.content, 0);
    const fp = readTlv(seq.content, alg.next);
    if (alg.tag !== 0x0c || bytesToUtf8(alg.content) !== PQ_EXT_ALG) return null;
    if (fp.tag !== 0x04 || fp.content.length !== 32 || fp.next !== seq.content.length) return null;
    return bytesToHex(fp.content);
  } catch {
    return null;
  }
}

/**
 * The extnValue (DER of SourceKitPqKey) for an org CA to place under
 * OID_SOURCEKIT_PQ_KEY. For CA tooling and tests; the app never issues.
 */
export function encodePqKeyExtensionValue(fingerprintHex: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/i.test(fingerprintHex)) throw new Error('PQ fingerprint must be 32 bytes of hex');
  const alg = utf8ToBytes(PQ_EXT_ALG);
  const fp = hexToBytes(fingerprintHex.toLowerCase());
  // Every length here is under 128, so short-form DER lengths suffice.
  const body = new Uint8Array([0x0c, alg.length, ...alg, 0x04, fp.length, ...fp]);
  return new Uint8Array([0x30, body.length, ...body]);
}
