// Source Kit 0.1.0 — AES-256-GCM vault encryption
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * AES-256-GCM vault encryption. Pure — depends only on @noble/ciphers.
 *
 * File layout: [ 12-byte nonce ][ ciphertext ][ 16-byte GCM tag ]
 * (noble's gcm appends the tag to the ciphertext.)
 *
 * The vault key is a random 256-bit value kept in the OS keychain
 * (see src/vault/vaultFs.ts). This module never touches storage.
 */

import { gcm } from '@noble/ciphers/aes';
import { randomBytes } from '@noble/hashes/utils';
import { concatBytes } from './bytes';

const NONCE_LEN = 12;

/**
 * Nonces are 96 random bits per message. Under one key the collision bound is
 * about 2^-32 after 2^32 messages; a vault writes thousands, so random nonces
 * are safe here and need no counter state that a restore could roll back.
 *
 * `aad` (additional authenticated data) is bound into the tag but not stored:
 * the reader must supply the same bytes. Callers use it to bind a blob to its
 * format and version (and, where relevant, its item id), so a ciphertext cannot
 * be replayed as a different file kind. Omitted, the blob is the original
 * no-AAD layout, byte-compatible with everything sealed before AAD existed.
 */
export function encryptBytes(key: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new Error('Vault key must be 32 bytes');
  const nonce = randomBytes(NONCE_LEN);
  const sealed = gcm(key, nonce, aad).encrypt(plaintext);
  return concatBytes(nonce, sealed);
}

export function decryptBytes(key: Uint8Array, blob: Uint8Array, aad?: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new Error('Vault key must be 32 bytes');
  if (blob.length < NONCE_LEN + 16) throw new Error('Encrypted blob too short');
  const nonce = blob.subarray(0, NONCE_LEN);
  const sealed = blob.subarray(NONCE_LEN);
  // Throws on authentication-tag mismatch, including a wrong or missing AAD.
  return gcm(key, nonce, aad).decrypt(sealed);
}

export function generateVaultKey(): Uint8Array {
  return randomBytes(32);
}
