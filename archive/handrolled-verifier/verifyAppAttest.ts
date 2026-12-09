// Source Kit 0.1.0 — offline verification of the com.verify.app-attest assertion
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Offline verification of the com.verify.app-attest assertion — the check
 * the badge always implied but nobody performed.
 *
 * The assertion carries everything needed (emulated key attestation):
 *   { format, attestationBase64, challengeBase64, boundFingerprint }
 *
 * Format /3 adds one Apple assertion made at capture:
 *   { captureAssertionBase64, boundMediaSha256 }
 *
 * We verify, fully offline:
 *   1. The x5c chain walks to the PINNED Apple App Attestation root
 *      (signatures, CA flags, validity at attestation-MINT time — Apple
 *      issues App Attest credential certificates with windows measured in
 *      days; the attestation is an enrollment-time artifact and is never
 *      re-dated by the signing time of the media it later vouches for).
 *   2. authData's rpIdHash is SHA-256 of our Apple App ID — the attestation
 *      was minted for a genuine Source Kit build, not another app.
 *   3. The nonce Apple signed into the leaf certificate's extension
 *      1.2.840.113635.100.8.2 equals
 *        SHA256(authData ‖ SHA256(challenge ‖ signingPublicKey))
 *      where signingPublicKey is the key in the manifest's own signing
 *      certificate — so Apple's hardware certificate vouches for THE key
 *      that signed this file, not some other key.
 *   4. boundFingerprint equals SHA-256 of that same signing key.
 *   5. (format /3) The capture assertion verifies under the attested
 *      credential key over SHA256(authenticatorData ‖ SHA256(domain ‖
 *      media hash ‖ signing key)), and names this file's own media hash.
 *      Apple's Enclave signed it at capture, for this file and no other.
 *
 * Anything less than all of them is reported as failed with the reason — a
 * forged or foreign attestation is evidence against the file, never noise.
 *
 * The signCount inside the capture assertion is read and reported, never
 * judged. Apple increments it per assertion, so a run of captures from one
 * key must show it climbing; a repeat or a step backward is a replay. That
 * comparison needs a history of this key, which nothing here keeps and
 * nothing anywhere is told — so the count is surfaced for a reader who has
 * such a history, rather than checked by a verifier that does not.
 */

import { decode } from 'cbor-x';
import { sha256 } from '@noble/hashes/sha256';
import { p256 } from '@noble/curves/p256';
import { base64ToBytes, bytesToHex, bytesToUtf8, concatBytes, equalBytes } from '../../src/lib/bytes';
import { asciiToBytes } from '../../src/lib/bytes';
import { APPLE_ATTEST_ROOT_DER, VERIFY_APPLE_APP_IDS, appIdForRpIdHash, CAPTURE_ASSERTION_DOMAIN } from '../../src/lib/appleAttestRoot';
import { parseCertificate, readTlv, verifyChain, OID_APPLE_ATTEST_NONCE } from '../../src/lib/x509';

export interface AppAttestVerification {
  present: boolean;
  /** All checks passed. False whenever present but anything failed. */
  valid: boolean;
  /** Plain-English outcome for the report (null when valid). */
  reason: string | null;
  /** What was checked — surfaced verbatim in the verbose panel. */
  checksPerformed: string[];
  /**
   * Which Apple authenticator minted the attestation — 'production' or
   * 'development' (aaguid). Surfaced so the trust ladder can say which
   * environment vouches; null when absent or unparseable.
   */
  attestationEnv: 'production' | 'development' | null;
  /**
   * The window in which Apple minted this attestation: the intersection of
   * the x5c chain's validity windows, bounded by the short-lived leaf.
   * Null when not computed.
   */
  mintWindow: { notBeforeMs: number; notAfterMs: number } | null;
  /**
   * The per-capture assertion (format /3). Null when the attestation
   * predates it — an older exhibit, not a defect.
   */
  captureAssertion: {
    /** Apple's Enclave counter for this key at the moment of capture. */
    signCount: number;
    /** The media hash the assertion is bound to, hex. */
    boundMediaSha256: string;
    /** Whether the bound hash was cross-checked against this file's own
     *  hard binding. False on the BMFF path, where the hard binding is a
     *  box-exclusion hash rather than a whole-file one. */
    mediaCrossChecked: boolean;
  } | null;
}

const NOT_PRESENT: AppAttestVerification = { present: false, valid: false, reason: null, checksPerformed: [], attestationEnv: null, mintWindow: null, captureAssertion: null };

/** Extracts the 32-byte nonce from the Apple extension's extnValue. */
function extractAppleNonce(extnValue: Uint8Array): Uint8Array | null {
  // Expected shape: SEQUENCE { [1] { OCTET STRING (32) } } — but tolerate an
  // extra SEQUENCE layer inside [1]; require EXACTLY ONE 32-byte octet
  // string inside the extension, and only within context tag [1].
  const found: Uint8Array[] = [];
  const walk = (b: Uint8Array, insideA1: boolean): void => {
    let o = 0;
    while (o < b.length) {
      let tlv;
      try { tlv = readTlv(b, o); } catch { return; }
      o = tlv.next;
      if (tlv.tag === 0x04 && insideA1 && tlv.content.length === 32) found.push(tlv.content);
      else if (tlv.tag === 0xa1) walk(tlv.content, true);
      else if (tlv.tag === 0x30) walk(tlv.content, insideA1);
    }
  };
  walk(extnValue, false);
  return found.length === 1 ? found[0] : null;
}

/**
 * @param assertion  com.verify.app-attest payload — the decoded object
 *                   (0.20.4: our writer's 'json' boxes and the c2pa-swift
 *                   SDK's 'cbor' boxes decode to the SAME object upstream;
 *                   the carrier byte is not evidence) or raw content bytes
 *                   (undecodable carrier — parsed as JSON here so garbage
 *                   still fails red on parse merit). Null = absent.
 * @param signerPublicKey uncompressed point from the manifest's signing cert
 */
export function verifyAppAttestAssertion(
  assertion: Record<string, unknown> | Uint8Array | null,
  signerPublicKey: Uint8Array | null,
  /** This file's own whole-file hard-binding hash, when it has one, so the
   *  capture assertion can be shown to name THIS media. Null on the BMFF
   *  path; the assertion is still verified, the cross-check is not. */
  mediaSha256?: Uint8Array | null,
): AppAttestVerification {
  if (!assertion) return NOT_PRESENT;
  const checks: string[] = [];
  let attestationEnv: 'production' | 'development' | null = null;
  let mintWindow: { notBeforeMs: number; notAfterMs: number } | null = null;
  let captureAssertion: AppAttestVerification['captureAssertion'] = null;
  const fail = (reason: string): AppAttestVerification => ({ present: true, valid: false, reason, checksPerformed: checks, attestationEnv, mintWindow, captureAssertion });

  let payload: {
    format?: string;
    attestationBase64?: string;
    challengeBase64?: string;
    boundFingerprint?: string;
    captureAssertionBase64?: string;
    boundMediaSha256?: string;
  };
  if (assertion instanceof Uint8Array) {
    try {
      payload = JSON.parse(bytesToUtf8(assertion));
    } catch {
      return fail('attestation assertion is not the expected JSON payload');
    }
  } else {
    // Pre-decoded (JSON or CBOR carrier — both land here as the same map).
    payload = assertion as typeof payload;
  }
  const knownFormat = payload.format === 'exhibit-app-attest/2' || payload.format === 'exhibit-app-attest/3';
  if (!knownFormat || !payload.attestationBase64 || !payload.challengeBase64 || !payload.boundFingerprint) {
    return fail('attestation assertion has an unrecognized format');
  }
  if (payload.format === 'exhibit-app-attest/3' && (!payload.captureAssertionBase64 || !payload.boundMediaSha256)) {
    return fail('assertion declares a per-capture binding but does not carry one');
  }
  if (!signerPublicKey) return fail('no signer public key to bind against');

  // 1. Parse the attestation object and walk its chain to the pinned root.
  let att: { fmt?: string; attStmt?: { x5c?: unknown[] }; authData?: Uint8Array };
  try {
    att = decode(base64ToBytes(payload.attestationBase64)) as typeof att;
  } catch {
    return fail('attestation object is not valid CBOR');
  }
  if (att.fmt !== 'apple-appattest') return fail('not an apple-appattest statement');
  const x5c = att.attStmt?.x5c;
  if (!Array.isArray(x5c) || x5c.length < 2 || !att.authData) return fail('attestation is missing its certificate chain or authData');
  // Byte strings only (audit fix 5): `new Uint8Array(n)` on a CBOR integer
  // allocates n zero bytes, so x5c: [2000000000, …] was a memory bomb.
  if (!x5c.every((c) => c instanceof Uint8Array) || !(att.authData instanceof Uint8Array)) {
    return fail('attestation is missing its certificate chain or authData');
  }

  const chain = verifyChain(x5c.map((c) => new Uint8Array(c as Uint8Array)), [APPLE_ATTEST_ROOT_DER], null);
  checks.push(`Apple certificate chain → pinned Apple App Attestation root (${chain.linkCount} certs)`);
  if (!chain.linksValid) return fail(`Apple certificate chain broken: ${chain.reason}`);
  if (!chain.anchored) return fail('certificate chain does not reach the Apple App Attestation root');

  // Chain validity is evaluated at attestation-MINT time, never at the
  // media's signing time. Apple issues App Attest credential certificates
  // with validity windows measured in days: the attestation is an
  // enrollment-time artifact, verified once at mint, and Apple does not
  // re-date it for the media it later vouches for. Checking the chain at the
  // TSA-anchored signing time therefore false-fails every genuine file
  // captured more than a few days after enrollment. The correct check: the
  // chain's validity windows must have a non-empty intersection — there existed a moment when
  // every link was simultaneously valid — and the short-lived leaf's window
  // bounds when Apple minted this attestation.
  let mintEarliest = -Infinity;
  let mintLatest = Infinity;
  for (const c of x5c) {
    let pc;
    try {
      pc = parseCertificate(new Uint8Array(c as Uint8Array));
    } catch {
      return fail('a certificate in the attestation chain failed to parse');
    }
    if (pc.notBeforeMs > mintEarliest) mintEarliest = pc.notBeforeMs;
    if (pc.notAfterMs < mintLatest) mintLatest = pc.notAfterMs;
  }
  if (!(mintEarliest <= mintLatest)) {
    return fail('attestation certificates were never simultaneously valid — not a genuine Apple issuance');
  }
  mintWindow = { notBeforeMs: mintEarliest, notAfterMs: mintLatest };
  checks.push(
    `chain valid at attestation-mint time — the chain-wide validity intersection (${new Date(mintEarliest).toISOString().slice(0, 10)} → ${new Date(mintLatest).toISOString().slice(0, 10)}) bounds when Apple minted this attestation; an enrollment artifact is not re-dated by the media's signing time`,
  );

  // 2. rpIdHash binds the attestation to THIS app.
  const authData = new Uint8Array(att.authData);
  // The app ships as two builds under one team, so the hash is matched
  // against both App IDs and the report names the one it matched.
  const mintedFor = appIdForRpIdHash(authData.subarray(0, 32), sha256, asciiToBytes);
  checks.push(
    mintedFor
      ? `attestation minted for this app (rpIdHash = SHA-256 of ${mintedFor})`
      : `attestation names none of ${VERIFY_APPLE_APP_IDS.join(', ')}`,
  );
  if (!mintedFor) return fail('attestation was minted for a different app');

  // 2b. Attested credential data:
  //   aaguid(16) | credIdLen(2) | credId | credPublicKey(COSE)
  // The aaguid identifies a genuine Apple App Attest authenticator
  // (production vs development); the credential ID must be SHA-256 of the
  // credential key (Apple's construction); and the leaf certificate's key
  // must BE that credential key — binding the x5c chain to this authData,
  // which blocks mix-and-match of two genuine attestations.
  if (authData.length < 55) return fail('authData too short for attested credential data');
  const flags = authData[32];
  if (!(flags & 0x40)) return fail('attested credential data flag not set in authData');
  const aaguid = authData.subarray(37, 53);
  const isProd = equalBytes(aaguid, concatBytes(asciiToBytes('appattest'), new Uint8Array(7)));
  const isDev = equalBytes(aaguid, asciiToBytes('appattestdevelop'));
  if (!isProd && !isDev) return fail('unrecognized aaguid — not an Apple App Attest authenticator');
  attestationEnv = isProd ? 'production' : 'development';
  checks.push(`genuine Apple App Attest authenticator (aaguid: ${isProd ? 'production build' : 'development build'})`);
  const credIdLen = (authData[53] << 8) | authData[54];
  const credId = authData.subarray(55, 55 + credIdLen);
  let credPub: Uint8Array;
  try {
    const credKey = decode(authData.subarray(55 + credIdLen)) as Map<number, unknown> | Record<string, unknown>;
    const get = (m: Map<number, unknown> | Record<string, unknown>, k: number) =>
      (m instanceof Map ? m.get(k) : m[String(k)]) as Uint8Array | undefined;
    const cx = get(credKey, -2), cy = get(credKey, -3);
    if (!cx || !cy || cx.length !== 32 || cy.length !== 32) throw new Error('bad point');
    credPub = concatBytes(new Uint8Array([0x04]), cx, cy);
  } catch {
    return fail('credential public key in authData is not a valid COSE P-256 key');
  }
  if (!equalBytes(credId, sha256(credPub))) {
    return fail('credential ID is not SHA-256 of the credential public key');
  }
  checks.push('credential ID = SHA-256 of the attested key (authData internally consistent)');

  // 3. The nonce binds Apple's certificate to THE signing key of this file.
  // base64ToBytes is strict — a garbage challenge must fail
  // the attestation cleanly, never throw through the whole verification.
  let clientDataHash: Uint8Array;
  try {
    clientDataHash = sha256(concatBytes(base64ToBytes(payload.challengeBase64), signerPublicKey));
  } catch {
    return fail('attestation challenge is not valid base64');
  }
  const expectedNonce = sha256(concatBytes(authData, clientDataHash));
  let leaf;
  try {
    leaf = parseCertificate(new Uint8Array(x5c[0] as Uint8Array));
  } catch {
    return fail('attestation leaf certificate failed to parse');
  }
  if (leaf.keyAlg.kind !== 'ec' || !equalBytes(leaf.keyAlg.point, credPub)) {
    return fail('attestation certificate key does not match the attested credential key');
  }
  checks.push('attestation certificate and authData vouch for the same Apple hardware key');
  const ext = leaf.extensions.get(OID_APPLE_ATTEST_NONCE);
  if (!ext) return fail('Apple nonce extension missing from the attestation certificate');
  const nonce = extractAppleNonce(ext.value);
  checks.push('Apple-signed nonce extension parsed from the attestation certificate (real DER, not substring match)');
  if (!nonce) return fail('could not parse a unique nonce from the Apple extension');
  if (!equalBytes(nonce, expectedNonce)) {
    return fail("attestation is not bound to this file's signing key (nonce mismatch)");
  }
  checks.push('nonce = SHA256(authData ‖ SHA256(challenge ‖ signing key)) — Apple vouches for THE key that signed this file');

  // 4. The declared fingerprint matches the signing key.
  const fpOk = payload.boundFingerprint === bytesToHex(sha256(signerPublicKey));
  checks.push('bound fingerprint equals SHA-256 of the manifest signing key');
  if (!fpOk) return fail('bound fingerprint does not match the signing key');

  // 5. The per-capture assertion: Apple's Enclave, at capture, over this
  //    file's media hash. Absent on format /2 — an older exhibit.
  if (payload.format === 'exhibit-app-attest/3') {
    const declared = payload.boundMediaSha256!;
    if (!/^[0-9a-f]{64}$/.test(declared)) {
      return fail('the capture assertion names a media hash that is not a SHA-256');
    }
    if (mediaSha256 && bytesToHex(mediaSha256) !== declared) {
      return fail("the capture assertion names a media hash that is not this file's");
    }
    let assertObj: { signature?: Uint8Array; authenticatorData?: Uint8Array };
    try {
      assertObj = decode(base64ToBytes(payload.captureAssertionBase64!)) as typeof assertObj;
    } catch {
      return fail('the capture assertion did not decode as an Apple assertion object');
    }
    const sig = assertObj?.signature instanceof Uint8Array ? new Uint8Array(assertObj.signature) : null;
    const authD = assertObj?.authenticatorData instanceof Uint8Array ? new Uint8Array(assertObj.authenticatorData) : null;
    if (!sig || !authD || authD.length < 37) {
      return fail('the capture assertion is missing its signature or authenticator data');
    }
    // Same two App IDs, and the capture assertion must name the SAME build
    // the attestation did — a mixed pair is not a Source Kit capture.
    const assertedFor = appIdForRpIdHash(authD.subarray(0, 32), sha256, asciiToBytes);
    if (!assertedFor || assertedFor !== mintedFor) {
      return fail('the capture assertion was made for a different app');
    }
    // SHA256(domain ‖ media hash ‖ signing key) — the same construction the
    // capture path asked Apple to sign, rebuilt from this file alone.
    const captureClientData = sha256(concatBytes(
      asciiToBytes(CAPTURE_ASSERTION_DOMAIN),
      hexToBytes32(declared),
      signerPublicKey,
    ));
    if (!verifyCaptureAssertionSignature(sig, authD, captureClientData, credPub)) {
      return fail('the per-capture signature does not verify under the attested key');
    }
    const signCount = (authD[33] << 24 | authD[34] << 16 | authD[35] << 8 | authD[36]) >>> 0;
    captureAssertion = { signCount, boundMediaSha256: declared, mediaCrossChecked: !!mediaSha256 };
    checks.push('capture assertion verified under the attested Apple key — the Enclave signed THIS media hash at capture');
    checks.push(mediaSha256
      ? "capture assertion's media hash equals this file's own hard binding"
      : "capture assertion's media hash could not be cross-checked against a whole-file hard binding on this path");
    checks.push(`Apple Enclave counter at capture: ${signCount} (reported, not judged — a replay shows as a count that did not advance)`);
  }

  return { present: true, valid: true, reason: null, checksPerformed: checks, attestationEnv, mintWindow, captureAssertion };
}

/**
 * The assertion signature: ECDSA P-256 over SHA256(authenticatorData ‖
 * clientDataHash), DER-encoded, by the attested key.
 *
 * `lowS: false` is stated, not left to a default. The Secure Enclave does
 * not normalize S, so about half of all genuine assertions carry a high S
 * value, and a verifier that rejected those as malleable would refuse half
 * of all real captures. Every other ECDSA check in this codebase says the
 * same thing; this one says it too, and the suite holds it to that.
 */
export function verifyCaptureAssertionSignature(
  sig: Uint8Array,
  authenticatorData: Uint8Array,
  clientDataHash: Uint8Array,
  credPub: Uint8Array,
): boolean {
  try {
    return p256.verify(sig, sha256(concatBytes(authenticatorData, clientDataHash)), credPub, {
      prehash: false,
      lowS: false,
      format: 'der',
    });
  } catch {
    return false;
  }
}

/**
 * The other reading of Apple's "signature valid for nonce": ECDSA over
 * SHA-256 of the nonce, as a library that hashes its input would compute
 * it. Not used to accept anything. The capture-time self-check reports
 * which construction a real device's assertion satisfies, so the answer
 * comes from hardware rather than from reading documentation.
 */
export function verifyCaptureAssertionSignatureDoubleHash(
  sig: Uint8Array,
  authenticatorData: Uint8Array,
  clientDataHash: Uint8Array,
  credPub: Uint8Array,
): boolean {
  try {
    const nonce = sha256(concatBytes(authenticatorData, clientDataHash));
    return p256.verify(sig, sha256(nonce), credPub, { prehash: false, lowS: false, format: 'der' });
  } catch {
    return false;
  }
}

/** The attested credential key from an attestation object's authData,
 *  uncompressed. Null when the object does not parse. */
export function attestedCredentialKey(attestationBase64: string): Uint8Array | null {
  try {
    const att = decode(base64ToBytes(attestationBase64)) as { authData?: Uint8Array };
    if (!(att?.authData instanceof Uint8Array)) return null;
    const authData = new Uint8Array(att.authData);
    if (authData.length < 55) return null;
    const credIdLen = (authData[53] << 8) | authData[54];
    const credKey = decode(authData.subarray(55 + credIdLen)) as Map<number, unknown> | Record<string, unknown>;
    const get = (m: Map<number, unknown> | Record<string, unknown>, k: number) =>
      (m instanceof Map ? m.get(k) : m[String(k)]) as Uint8Array | undefined;
    const cx = get(credKey, -2), cy = get(credKey, -3);
    if (!cx || !cy || cx.length !== 32 || cy.length !== 32) return null;
    return concatBytes(new Uint8Array([0x04]), cx, cy);
  } catch {
    return null;
  }
}

/** The signature and authenticator data out of an assertion object. */
export function decodeAssertionObject(assertionBase64: string): { signature: Uint8Array; authenticatorData: Uint8Array } | null {
  try {
    const a = decode(base64ToBytes(assertionBase64)) as { signature?: Uint8Array; authenticatorData?: Uint8Array };
    if (!(a?.signature instanceof Uint8Array) || !(a?.authenticatorData instanceof Uint8Array)) return null;
    return { signature: new Uint8Array(a.signature), authenticatorData: new Uint8Array(a.authenticatorData) };
  } catch {
    return null;
  }
}

/** 64 hex chars to 32 bytes. Callers validate the shape first. */
function hexToBytes32(hex: string): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
