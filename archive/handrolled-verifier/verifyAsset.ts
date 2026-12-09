// Source Kit 0.1.0 — independent verifier, kept as the oracle
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Verification pipeline — the desk editor's path.
 *
 *   photo:  extract embedded manifest (APP11) → verify COSE signature →
 *           recompute hash.data binding → verdict
 *   video:  extract embedded manifest (uuid box) → verify COSE signature →
 *           recompute c2pa.hash.bmff.v2 binding → verdict
 *   legacy: sidecar JSON + media file → re-hash → compare → verify → verdict
 *
 * Every failure mode is a distinct, plainly-worded verdict. Nothing here
 * ever "upgrades" uncertainty into confidence.
 */

import { extractManifest, stripManifest, isJpeg } from './jpegApp11';
import { recordFromManifestBytes } from '../../src/provenance/manifest';
import { extractC2paStore, parseManifest, parseManifestChain, verifyManifest, timestampMessageForSignature, timestampMessageForClaim, bstr } from './c2pa';
import { extractC2paStoreBmff, stripC2paFromBmff, isBmff, BmffUnsupported, BmffAmbiguous } from './bmff';
import { isPng, extractCaBx, stripCaBx } from './png';
import { verifyRecordSignature } from '../../src/lib/sign';
import { compareAppVersion, pqFingerprint, pqFingerprintFromCertExtensions, pqPublicBlockFrom, PQ_ALWAYS_SINCE_VERSION, type PqLayerCheck, type PqLayerName, type PqStatus } from '../../src/lib/pq';
import { pinnedSignerFor } from '../../src/lib/signerTrustList';
import { base64ToBytes } from '../../src/lib/bytes';
import { isValidTip } from '../../src/lib/beacon';
import { sha256Hex } from '../../src/lib/sign';
import { isAttestationRecord, type AttestationRecord } from '../../src/provenance/manifest';
import type { SignerTrust } from '../../src/lib/trustProvider';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '../../src/lib/bytes';
import { parseCertificate, publicKeyFromCert, verifyChain } from '../../src/lib/x509';
import { verifyTimestampToken } from '../../src/lib/rfc3161';
import { pinnedTsaFor } from '../../src/lib/tsaTrustList';
import { verifyAppAttestAssertion, type AppAttestVerification } from './verifyAppAttest';

export type VerdictCode =
  | 'INTACT'             // signature valid + bytes identical to what was signed
  | 'CONTENT_MODIFIED'   // signature valid, but the media changed after signing
  | 'SIGNATURE_INVALID'  // the manifest itself was tampered with
  | 'NO_ATTESTATION'     // no Source Kit manifest found
  | 'NOT_JPEG'           // embedded photo flow only supports JPEG
  | 'NOT_BMFF'           // embedded video flow only supports MP4/MOV
  | 'UNSUPPORTED'        // manifest present, but uses structures this build can't check (e.g. merkle aux boxes)
  | 'UNREADABLE';        // corrupt file / parse failure

export interface VerificationReport {
  verdict: VerdictCode;
  record: AttestationRecord | null;
  /** Present when a C2PA manifest was found and checked. */
  c2pa?: {
    generator: string | null;
    /**
     * Which claim box parsed: 1 = 'c2pa.claim' (our hand-rolled signer),
     * 2 = 'c2pa.claim.v2' (c2pa-rs / the c2pa-swift SDK path). Signed
     * content — for files whose generator is ours, the reliable
     * discriminator of which signing pipeline produced the manifest.
     */
    claimVersion: 1 | 2;
    alg: string | null;
    claimAssertionsMatch: boolean;
    /** True when the embedded telemetry is a Source Kit record from this ecosystem. */
    hasVerifyTelemetry: boolean;
    /** Why the asset hash failed, when it did — 'void-binding' means the
        declared exclusions exempt the hash input (integrity UNPROVEN, not
        proven tamper). Surfaced so verdict surfaces can say it precisely. */
    assetHashFailure: 'mismatch' | 'void-binding' | null;
    /** SHA-256 of the signing key, hex — the signer's public identity. */
    signerFingerprint: string | null;
    /**
     * Mechanical verification of the COSE x5chain (signatures, name chaining,
     * CA flags, validity at verified signing time). The top of the chain is
     * always self-asserted here — a valid chain proves structure, not that
     * the named org actually vouches for this key.
     */
    certChain: {
      length: number;
      linksValid: boolean;
      reason: string | null;
      topSubject: string | null;
      /**
       * False when the chain could not be evaluated at all (parse/coverage
       * gap in this verifier) — neutral, never red. True (or absent in
       * older reports) means a real cryptographic verdict.
       */
      checked?: boolean;
    } | null;
    /** Real, offline App Attest verification — never a presence check. */
    appAttest: AppAttestVerification;
    /**
     * PQ dual-signature layer — claim-level and record-level
     * checks, each null when the capture carries no PQ layer. Software-key
     * custody: this layer hedges a future P-256 break; it is never a second
     * hardware anchor and must be labeled as such wherever it is displayed.
     */
    pq: { claim: PqLayerCheck | null; record: PqLayerCheck | null };
    /**
     * The signing certificate's names, read from the x5chain leaf the COSE
     * signature was checked against. A record's `orgCredential` is a mirror
     * the signer writes about itself; these are what the certificate says.
     * `anchor` is a published C2PA trust-list entry the presented chain
     * contains — meaningful only together with certChain.linksValid.
     */
    signerCert: {
      subjectCN: string | null;
      subjectOrg: string | null;
      issuerCN: string | null;
      issuerOrg: string | null;
      serialHex: string;
      anchor: { name: string } | null;
      /**
       * The ML-DSA-65 fingerprint the leaf binds in the Source Kit PQ
       * extension (pq.ts OID_SOURCEKIT_PQ_KEY), or null. Meaningful only
       * when the chain holds: then the issuer demands a PQ layer from this
       * signer, and its absence is evidence (derive.ts derivePqSeal).
       */
      pqFingerprint: string | null;
    } | null;
    /**
     * Whether the Source Kit record inside the manifest was signed by the
     * same key as the manifest itself. Every Source Kit signer (device,
     * assignment, de-identified ephemeral key) signs both with one key, so
     * false means a record signed by someone else was carried into this
     * file: its byline, place and time are not this signer's. Null when
     * there is no record or the leaf key could not be read.
     */
    recordKeyMatchesLeaf: boolean | null;
    timestamps: {
      /** Tokens embedded (witness count claimed). */
      present: number;
      /** Tokens that passed full cryptographic verification. */
      valid: number;
      /**
       * Valid tokens whose authority is on the pinned TSA trust list
       * (src/lib/tsaTrustList.ts). ONLY these anchor verified time for
       * roster-membership and certificate-validity evaluation — an
       * unpinned TSA's genTime is self-asserted by an unvetted operator.
       */
      trusted: number;
      /**
       * Tokens this verifier could not evaluate at all (unparseable or
       * unsupported structure/algorithm). Disclosed, NEVER counted as
       * failures — a parser gap is not tamper evidence.
       */
      unchecked: number;
      /** Display names of the pinned authorities that countersigned. */
      trustedNames: string[];
      /** Earliest genTime among VALID tokens (any authority, pinned or not). */
      earliestValidUtc: string | null;
      /** Earliest genTime among TRUSTED tokens — null when no pinned TSA countersigned. */
      earliestTrustedUtc: string | null;
      tsaNames: string[];
      /** Why each invalid token failed. */
      failures: string[];
    };
  };
  /** Present when a record was found — details for the UI. */
  checks: {
    manifestFound: boolean;
    signatureValid: boolean | null;
    fingerprintMatches: boolean | null;
    assetHashMatches: boolean | null;
    recomputedSha256: string | null;
  };
  /** Every check actually performed — the verbose panel shows both lists. */
  checksPerformed: string[];
  /** Every check NOT performed, with the reason — absence of a check is itself disclosed. */
  checksNotPerformed: string[];
  /**
   * Trust axis: WHO vouches for the signing key,
   * resolved through anchors OUTSIDE the file — part of the DATA MODEL,
   * not a switch statement in a React component. A desk scripting against
   * verifyPhotoBytes sees the same 'unknown' the UI renders amber.
   * null/undefined = NOT RESOLVED (no resolver supplied) — disclosed in
   * checksNotPerformed, never silently green.
   */
  signerTrust?: SignerTrust | null;
  /**
   * The post-quantum layer, classified once for every surface
   * (src/lib/pq.ts PqStatus). Evidence beside the verdict, never an input to
   * it: the verdict above is computed without reading this. Absent on
   * reports that found no record or manifest to evaluate.
   */
  pqStatus?: PqStatus;
}

/**
 * Optional anchors for the trust axis. The resolver is injected because
 * anchor storage differs by host (app keychain, desk localStorage, a
 * script's own files) — the verifier must not import any of them.
 */
export interface VerifyOptions {
  trustResolver?: (input: {
    fingerprint: string;
    verifiedAtMs: number | null;
    orgChain: { linksValid: boolean; topSubject: string | null; issuer: string | null } | null;
  }) => Promise<SignerTrust> | SignerTrust;
}

const noChecks = {
  manifestFound: false,
  signatureValid: null,
  fingerprintMatches: null,
  assetHashMatches: null,
  recomputedSha256: null,
};

/** Every report carries both lists — even a bare one. */
const NO_EXTRAS = { checksPerformed: [] as string[], checksNotPerformed: [] as string[] };

export async function verifyPhotoBytes(bytes: Uint8Array, opts?: VerifyOptions): Promise<VerificationReport> {
  // PNG path — the manifest rides in a caBX chunk before IEND, hard-bound by
  // the same c2pa.hash.data byte-exclusion the JPEG path uses.
  if (isPng(bytes)) {
    const caBx = extractCaBx(bytes);
    if (!caBx) {
      return { verdict: 'NO_ATTESTATION', record: null, checks: { ...noChecks }, ...NO_EXTRAS };
    }
    const manifest = parseManifest(caBx.store);
    if (!manifest) {
      return { verdict: 'SIGNATURE_INVALID', record: null, checks: { ...noChecks, manifestFound: true }, ...NO_EXTRAS };
    }
    return c2paReport(bytes, manifest, caBx.store, () => sha256Hex(stripCaBx(bytes)), { start: caBx.chunkStart, length: caBx.chunkLength }, opts);
  }

  if (!isJpeg(bytes)) {
    return { verdict: 'NOT_JPEG', record: null, checks: { ...noChecks }, ...NO_EXTRAS };
  }

  // 1. Genuine C2PA path — what our camera embeds now, and what any
  //    third-party C2PA signer produces.
  const c2paStore = extractC2paStore(bytes);
  if (c2paStore) {
    const manifest = parseManifest(c2paStore.payload);
    if (!manifest) {
      return { verdict: 'SIGNATURE_INVALID', record: null, checks: { ...noChecks, manifestFound: true }, ...NO_EXTRAS };
    }
    return c2paReport(bytes, manifest, c2paStore.payload, () => sha256Hex(stripManifest(bytes)), { start: c2paStore.segmentStart, length: c2paStore.segmentLength }, opts);
  }

  // 2. Legacy manifests (photos signed by pre-C2PA builds).
  const manifestBytes = extractManifest(bytes);
  if (!manifestBytes) {
    return { verdict: 'NO_ATTESTATION', record: null, checks: { ...noChecks }, ...NO_EXTRAS };
  }

  const record = recordFromManifestBytes(manifestBytes);
  if (!record || !isAttestationRecord(record)) {
    return { verdict: 'SIGNATURE_INVALID', record: null, checks: { ...noChecks, manifestFound: true }, ...NO_EXTRAS };
  }

  const rec = verifyRecordSignature(record);
  const { signatureValid, fingerprintMatches } = rec;

  let recomputed: string;
  try {
    recomputed = sha256Hex(stripManifest(bytes));
  } catch {
    return { verdict: 'UNREADABLE', record, checks: { ...noChecks, manifestFound: true }, ...NO_EXTRAS };
  }
  const assetHashMatches = recomputed === record.asset.sha256;

  let verdict: VerdictCode;
  if (!signatureValid) verdict = 'SIGNATURE_INVALID';
  else if (!assetHashMatches) verdict = 'CONTENT_MODIFIED';
  else verdict = 'INTACT';

  // Trust axis on the legacy path too — legacy records
  // carry a signer fingerprint; a supplied resolver gets its say.
  let legacyTrust: SignerTrust | null = null;
  const legacyNotPerformed = [
    'signer identity — legacy manifests carry no chain to evaluate; the signing key is self-asserted',
    'trusted time — legacy manifests carry no RFC 3161 countersignature',
  ];
  if (opts?.trustResolver && record.signer?.fingerprint) {
    try {
      legacyTrust = await opts.trustResolver({
        fingerprint: record.signer.fingerprint, verifiedAtMs: null, orgChain: null,
      });
    } catch {
      legacyNotPerformed.push('signer trust resolution FAILED (resolver threw) — signer unresolved');
    }
  } else if (!opts?.trustResolver) {
    legacyNotPerformed.push('signer trust — no resolver supplied by the caller; who vouches for this key is UNRESOLVED');
  }

  return {
    verdict,
    record,
    checks: {
      manifestFound: true,
      signatureValid,
      fingerprintMatches,
      assetHashMatches,
      recomputedSha256: recomputed,
    },
    checksPerformed: [
      'record signature verified against the embedded public key',
      'media re-hashed and compared to the signed hash',
      ...pqPerformedLines(rec.pq),
    ],
    checksNotPerformed: [...legacyNotPerformed, ...pqAbsentLines(pqStatusFor(null, rec.pq, false, record))],
    signerTrust: legacyTrust,
    pqStatus: pqStatusFor(null, rec.pq, false, record),
  };
}

/**
 * Classifies the PQ layer for display (PqStatus in src/lib/pq.ts).
 *
 * Read only from the checks above and from fields INSIDE the signed record,
 * so nothing outside the classical signature can move a file from one
 * state to another except by removing or replacing PQ bytes, which is the
 * thing the tamper states exist to show.
 *
 * Tamper outranks everything: one stripped or invalid layer beside a valid
 * one is still a file altered after signing.
 */
export function pqStatusFor(
  claim: PqLayerCheck | null,
  record: PqLayerCheck | null,
  claimShouldCarryPq: boolean,
  rec: AttestationRecord | null,
): PqStatus {
  // The claim layer counts when the record says it should be there, or
  // when something is there anyway (a present entry is checked either way).
  const layers: [PqLayerName, PqLayerCheck][] = [];
  if (claim && (claimShouldCarryPq || claim.present)) layers.push(['claim', claim]);
  if (record) layers.push(['record', record]);
  // The fingerprint a reader can match against a published one: computed
  // from the committed key, never the block's own label.
  const block = rec ? pqPublicBlockFrom(rec.pqKey) : null;
  const fingerprint = block ? pqFingerprint(block.publicKey) : null;
  const pick = (f: (c: PqLayerCheck) => boolean) => layers.filter(([, c]) => f(c)).map(([n]) => n);

  const stripped = pick((c) => c.keyCommitted && !c.present);
  if (stripped.length > 0) return { state: 'stripped', layers: stripped, fingerprint };
  const invalid = pick((c) => c.keyCommitted && c.present && !c.signatureValid);
  if (invalid.length > 0) return { state: 'invalid', layers: invalid, fingerprint };
  const verified = pick((c) => c.signatureValid);
  if (verified.length > 0 && fingerprint && block) {
    return { state: 'verified', layers: verified, fingerprint, custody: block.custody };
  }
  const unbound = pick((c) => c.present && !c.keyCommitted);
  if (unbound.length > 0) return { state: 'unbound', layers: unbound };
  return pqAbsence(rec);
}

/**
 * Whether a record with no PQ layer is one Source Kit would have signed
 * post-quantum. Every input is inside the signed payload. Three kinds of
 * record leave it out by design and say so in fields a forger cannot add
 * without the classical key: de-identified copies (a long-lived PQ key
 * would re-link them), assignment-key captures from builds before each
 * assignment had its own PQ key, and captures older than the PQ layer
 * itself.
 */
function pqAbsence(rec: AttestationRecord | null): PqStatus {
  if (!rec) return { state: 'absent', expected: false, why: 'no Source Kit record in this file' };
  if (rec.deidentified) return { state: 'absent', expected: false, why: 'a de-identified copy, which leaves the post-quantum layer out by design' };
  // Assignment captures carry the assignment's own PQ key from this build on;
  // earlier builds left the layer out, and the record names no build
  // boundary to tell the two apart, so absence here is never "expected".
  if (rec.assignment) return { state: 'absent', expected: false, why: 'signed with an assignment key; builds before per-assignment post-quantum keys left this layer out' };
  // A string, checked (audit fix 5, found by the fuzzer's record campaign):
  // isAttestationRecord does not type app.version, and a number here threw
  // in compareAppVersion — no verdict, UNREADABLE in the app.
  const version = typeof rec.app?.version === 'string' ? rec.app.version : '';
  const cmp = compareAppVersion(version, PQ_ALWAYS_SINCE_VERSION);
  if (cmp === null) return { state: 'absent', expected: false, why: 'the record names no version this verifier can compare' };
  if (cmp < 0) return { state: 'absent', expected: false, why: `made by ${rec.app.version}, before the post-quantum layer existed` };
  return {
    state: 'absent',
    expected: true,
    why: `made by ${rec.app.version}, which signs ordinary captures post-quantum; this one carries a classical signature only`,
  };
}

/** The checksNotPerformed line for an absent layer; nothing for any other state. */
function pqAbsentLines(status: PqStatus): string[] {
  if (status.state !== 'absent') return [];
  return [
    status.expected
      ? `post-quantum layer — none carried: ${status.why}. Not tamper evidence on its own (a capture whose PQ key was unavailable seals without one); a credential that lists this device's PQ key turns its absence into evidence`
      : `post-quantum layer — none carried (${status.why})`,
  ];
}

/** One honest line for a record-level PQ layer, in any path that has one. */
function pqPerformedLines(pq: PqLayerCheck | null): string[] {
  if (!pq) return [];
  if (pq.present && pq.signatureValid) {
    return [pq.custody === 'secure-enclave'
      ? 'post-quantum layer verified on the record (ML-DSA-65; the signed record declares a Secure Enclave key — hedges a future P-256 break)'
      : 'post-quantum layer verified on the record (ML-DSA-65, SOFTWARE key — hedges a future P-256 break; NOT a hardware anchor)'];
  }
  if (pq.present) {
    return ['post-quantum layer on the record FAILED — the classical layer still stands; the PQ layer proves nothing here'];
  }
  return ['post-quantum layer STRIPPED from the record: a PQ key is committed inside the signed payload but the PQ signature is missing — the file was altered after signing'];
}

/**
 * Video path — the same genuine C2PA verification over MP4/MOV containers:
 * the manifest lives in a uuid box, the hard binding is c2pa.hash.bmff.v2.
 * Videos without an embedded manifest report NO_ATTESTATION so the caller
 * can offer the sidecar flow.
 */
export async function verifyVideoBytes(bytes: Uint8Array, opts?: VerifyOptions): Promise<VerificationReport> {
  if (!isBmff(bytes)) {
    return { verdict: 'NOT_BMFF', record: null, checks: { ...noChecks }, ...NO_EXTRAS };
  }

  let store: ReturnType<typeof extractC2paStoreBmff>;
  try {
    store = extractC2paStoreBmff(bytes);
  } catch (e) {
    // A manifest is present but uses structures this build cannot check
    // (e.g. merkle aux boxes). "Unsupported" is the true statement —
    // "signature invalid" would condemn credentials we never evaluated.
    // The file is not condemned; it is unchecked here.
    if (e instanceof BmffUnsupported) {
      return {
        verdict: 'UNSUPPORTED', record: null,
        checks: { ...noChecks, manifestFound: true },
        checksPerformed: [],
        checksNotPerformed: [`everything — the manifest uses a structure this build cannot verify (${e.message}). Not a broken file, not tamper: unchecked.`],
      };
    }
    if (e instanceof BmffAmbiguous) {
      return {
        verdict: 'SIGNATURE_INVALID', record: null,
        checks: { ...noChecks, manifestFound: true },
        checksPerformed: [`the file carries more than one C2PA box (${e.message}) — which credentials it carries is ambiguous, and the extra box is not covered by any signature`],
        checksNotPerformed: [],
      };
    }
    return { verdict: 'SIGNATURE_INVALID', record: null, checks: { ...noChecks, manifestFound: true }, ...NO_EXTRAS };
  }
  if (!store) {
    return { verdict: 'NO_ATTESTATION', record: null, checks: { ...noChecks }, ...NO_EXTRAS };
  }

  const manifest = parseManifest(store.payload);
  if (!manifest) {
    return { verdict: 'SIGNATURE_INVALID', record: null, checks: { ...noChecks, manifestFound: true }, ...NO_EXTRAS };
  }
  return c2paReport(bytes, manifest, store.payload, () => sha256Hex(stripC2paFromBmff(bytes)), { start: store.boxStart, length: store.boxSize }, opts);
}

/** Shared C2PA report assembly for the JPEG, PNG and BMFF embedded paths. */
async function c2paReport(
  bytes: Uint8Array,
  manifest: NonNullable<ReturnType<typeof parseManifest>>,
  storePayload: Uint8Array,
  recomputeClean: () => string,
  manifestRange: { start: number; length: number },
  opts?: VerifyOptions
): Promise<VerificationReport> {
  const result = verifyManifest(bytes, manifest, manifestRange);
  const performed: string[] = [
    ...(result.signatureValid === true
      ? ['COSE signature over the claim verified']
      : result.signatureValid === false
        ? ['COSE signature over the claim FAILED — the claim bytes do not match this signature']
        : []),
    ...(result.assetHashFailure === 'void-binding' && !manifest.hashData && !manifest.hashBmff
      ? ['no signed hard-binding assertion — the signature is genuine but commits to no media bytes']
      : [`${manifest.hashBmff ? 'c2pa.hash.bmff.v2' : 'c2pa.hash.data'} hard binding recomputed over the file bytes`]),
    'assertion hashes cross-checked against the signed claim',
  ];
  if (result.assetHashFailure === 'void-binding') {
    performed.push(
      'asset hash binding is VOID: the declared exclusions exempt the hash input itself ' +
      '(the whole file, the media boxes, or not the manifest’s own range), the exclusion set is ' +
      'malformed, or the signed claim references no hard-binding assertion — the credentials commit ' +
      'to nothing, so integrity is UNPROVEN. This is defective credentials, not proven tamper.'
    );
  }
  const notPerformed: string[] = [];
  if (result.signatureValid === null) {
    notPerformed.push(
      `COSE signature over the claim NOT checked — the manifest signs with ${result.alg ?? 'an algorithm'} this build cannot verify; ` +
      'nothing about the signature is proven in either direction'
    );
  }

  // Our own media carries the full Source Kit record as the telemetry assertion.
  const telemetryRecord =
    manifest.telemetry && isAttestationRecord(manifest.telemetry) ? manifest.telemetry : null;
  // Defense in depth: the inner record carries its own ECDSA signature.
  const inner = telemetryRecord ? verifyRecordSignature(telemetryRecord) : null;
  if (inner) performed.push('inner Source Kit record signature verified (defense in depth)');

  // --- Post-quantum dual signature. ---
  // Two layers, two custodies — always labeled. A PQ FAILURE never flips the
  // verdict by itself (the classical layer is load-bearing today, and letting
  // PQ tampering flip INTACT to red would make the layer a downgrade attack
  // vector) — but tampering is reported loudly, and a stripped layer is
  // detectable because the committed key cannot leave the signed payload.
  const claimPq = result.pq;
  const recordPq = inner?.pq ?? null;
  // Where the ML-DSA signature is SUPPOSED to live, read from inside the
  // signed payload. Absent means 'claim+record' — every capture through
  // 0.18.9. From 0.19.0 the design is record-only: a general-purpose C2PA
  // writer has nowhere to park a claim entry, so the record carries the PQ
  // signature alone and its absence from the COSE header is by design, not
  // evidence of stripping. The declaration cannot be forged to silence the
  // warning: it is covered by the record signature. (Declared BEFORE first
  // use — a TDZ crash shipped in the first draft of this change.)
  const pqScope = telemetryRecord?.pqScope ?? 'claim+record';
  const claimShouldCarryPq = pqScope === 'claim+record';
  const pqStatus = pqStatusFor(claimPq, recordPq, claimShouldCarryPq, telemetryRecord);
  if (!claimPq && !recordPq) {
    notPerformed.push(...pqAbsentLines(pqStatus));
  } else {
    const pqWhere = (claim: PqLayerCheck | null, record: PqLayerCheck | null): string =>
      [claim?.signatureValid ? 'COSE claim' : null, record?.signatureValid ? 'record' : null].filter(Boolean).join(' + ');
    if (!claimShouldCarryPq && recordPq?.signatureValid) {
      notPerformed.push(
        'post-quantum layer on the COSE claim — not carried by design (this manifest declares pqScope: record). The media is still covered: the record signature is post-quantum and the record commits the media digest',
      );
    }
    if (claimPq?.signatureValid || recordPq?.signatureValid) {
      performed.push(
        // Custody as the signed block commits it (pq.ts PqCustody), never assumed.
        (recordPq ?? claimPq)?.custody === 'secure-enclave'
          ? `post-quantum layer verified on the ${pqWhere(claimPq, recordPq)} (ML-DSA-65; the signed record declares a Secure Enclave key — hedges a future P-256 break; key committed inside the signed payload)`
          : `post-quantum layer verified on the ${pqWhere(claimPq, recordPq)} (ML-DSA-65, SOFTWARE key — hedges a future P-256 break; NOT a second hardware anchor; key committed inside the signed payload)`,
      );
    }
    if (claimPq && claimPq.present && !claimPq.signatureValid) {
      performed.push(
        'post-quantum layer on the COSE claim FAILED (signature invalid or bound to no committed key) — the classical layer still stands; the PQ layer proves nothing here',
      );
    }
    if (recordPq && recordPq.present && !recordPq.signatureValid) {
      performed.push(
        'post-quantum layer on the inner record FAILED (signature invalid or key fingerprint mismatch) — the classical layer still stands; the PQ layer proves nothing here',
      );
    }
    const strippedClaim = claimShouldCarryPq && claimPq && !claimPq.present && claimPq.keyCommitted;
    const strippedRecord = recordPq && !recordPq.present && recordPq.keyCommitted;
    if (strippedClaim || strippedRecord) {
      performed.push(
        `post-quantum layer STRIPPED (${[strippedClaim ? 'COSE claim' : null, strippedRecord ? 'record' : null].filter(Boolean).join(' + ')}): a PQ key is committed inside the signed payload but the PQ signature is missing — the commitment cannot be removed without breaking the classical signature, so this file was altered after signing`,
      );
    }
  }
  // The COSE unprotected header carries the timestamp tokens, the PQ entry
  // and a zero pad, and sits outside the signature. A file that verifies
  // can still have had bytes written there afterward, so what the parser
  // found is stated rather than left for nobody to notice.
  if (manifest.unprotectedFindings.length > 0) {
    for (const f of manifest.unprotectedFindings) {
      performed.push(`COSE unprotected header: ${f}`);
    }
  } else {
    performed.push('COSE unprotected header carries only defined entries, and its pad is zero-filled');
  }

  // Device integrity, as the device described itself at capture. Signed,
  // so it cannot be edited afterward, and self-reported, so a compromised
  // device can put anything here. The app's own ladder has always shown
  // this; the standalone verifier did not, which meant a capture sealed on
  // a simulator read INTACT here with nothing said about it. Stated, never
  // scored: an emulator is not proof of a forgery and its absence is not
  // proof of a real camera.
  const di = telemetryRecord?.deviceIntegrity;
  if (di) {
    // Shape-guarded (audit fix 5): isAttestationRecord does not check this
    // block, and anyone can sign a record, so `deviceIntegrity: {}` threw
    // out of the verifier here — no verdict, UNREADABLE in the app.
    const jailbreaks = Array.isArray(di.jailbreakIndicators) ? di.jailbreakIndicators.length : 0;
    const injected = Array.isArray(di.runtimeInstrumentation?.injectedLibraries) ? di.runtimeInstrumentation!.injectedLibraries.length : 0;
    const flags = [
      di.emulatorSuspected ? 'emulator suspected' : null,
      jailbreaks > 0 ? `${jailbreaks} jailbreak indicator${jailbreaks === 1 ? '' : 's'}` : null,
      di.runtimeInstrumentation?.debuggerAttached ? 'debugger attached' : null,
      injected > 0 ? `${injected} injected librar${injected === 1 ? 'y' : 'ies'}` : null,
    ].filter(Boolean);
    performed.push(
      flags.length > 0
        ? `device integrity at capture (SELF-REPORTED): ${flags.join(', ')} — the device said this about itself, and a compromised device can say anything`
        : 'device integrity at capture (SELF-REPORTED): nothing flagged — the device said this about itself, and a compromised device can say anything',
    );
  } else {
    notPerformed.push('device integrity not stated: this record commits no integrity signals, so nothing is known either way about the machine that sealed it');
  }

  // The pose trace is signed DATA, not a check: its integrity rides the
  // record signature above. What it shows is for the desk to weigh.
  const poseTrace = telemetryRecord?.context?.poseTrace;
  if (poseTrace) {
    performed.push(
      `signed pose trace present (${poseTrace.samples} samples @ ${poseTrace.hz} Hz: gyro rotation rate, fused attitude, gravity-free acceleration) — integrity covered by the record signature; analysis is a desk-side, human-weighed step`,
    );
  }
  if (manifest.exif) {
    const fields = Object.keys(manifest.exif.data).filter((k) => k !== 'note').length;
    if (manifest.exif.referenced) {
      performed.push(
        `camera EXIF assertion present (${fields} fields: exposure/optics, camera-reported) — signed as self-reported metadata, hash cross-checked against the claim`,
      );
    } else {
      // Box surgery: a com.verify.exif box attached
      // AFTER signing still parses, but the signed claim never references it
      // — its bytes bind to nothing. Never the claim-bound string.
      notPerformed.push(
        `camera EXIF assertion box present (${fields} fields) but NOT referenced by the signed claim — carrying no cryptographic weight (attachable after signing; its contents bind to nothing)`,
      );
    }
  }
  // Bitcoin beacon: a signed TIME LOWER BOUND. The embedded
  // block hash could not have been known before that block was mined, so the
  // signature cannot predate it. The block hash is the objective part; the
  // signer's `observedAt` is its own clock. Never a verdict — shape-checked
  // and disclosed, exactly like the other self-reported signals.
  const beacon = telemetryRecord?.beacon;
  if (beacon) {
    if (isValidTip(beacon.blockHash, beacon.blockHeight)) {
      performed.push(
        `Bitcoin beacon (time lower bound): block #${beacon.blockHeight} (${beacon.blockHash.slice(0, 16)}…) observed via ${beacon.source} — this signature cannot predate that block; pair with the OTS anchor (upper bound) to bracket the signing moment`,
      );
    } else {
      notPerformed.push(
        'the signed Bitcoin beacon is malformed (not a plausible block hash/height) — its time-lower-bound claim is meaningless',
      );
    }
  }

  // --- Trusted time: verify every RFC 3161 token for real. ---
  // The countersigned message covers the bstr-WRAPPED protected header, exactly
  // as it sat in the COSE_Sign1 (c2pa-rs sigtst.rs::cose_countersign_data).
  // parseManifest hands us the UNWRAPPED header (cbor-x strips the bstr tag) —
  // passing it raw shifts the message three bytes and every genuine token fails
  // messageImprint.
  // The countersigned message depends on which COSE header carried the
  // tokens: v2 sigTst2 imprints the signature (CTT), v1 sigTst imprints the
  // CLAIM (RFC 9052 Sig_structure, payload = claim bytes — c2pa-rs
  // sigtst.rs::validate_cose_tst_info). Using the wrong one fails every
  // genuine token of the other version; the corpus proved both shapes.
  const expectedMessage = manifest.timestampVersion === 'v1-sigTst'
    ? timestampMessageForClaim(bstr(manifest.protectedHeader), manifest.claimBytes)
    : timestampMessageForSignature(bstr(manifest.protectedHeader), manifest.signature);
  const tokenResults = manifest.timestampTokens.map((t) => verifyTimestampToken(t, expectedMessage));
  const validTokens = tokenResults.filter((r) => r.tokenValid);
  const earliestValidUtc = validTokens.map((r) => r.genTimeUtc!).sort()[0] ?? null;
  const tsaNames = [...new Set(validTokens.map((r) => r.tsaName).filter((n): n is string => !!n))];
  // Only tokens we fully parsed and cryptographically FAILED count as tamper
  // evidence. A token this verifier could not parse or evaluate (checked ===
  // false — e.g. a TimeStampResp wrapper we unwrap, or an algorithm we do not
  // implement) is a limitation of this verifier: it must never turn a rung
  // red. verifyTimestampToken distinguishes the two so we don't have to.
  const failures = tokenResults.filter((r) => !r.tokenValid && r.checked).map((r) => r.reason ?? 'invalid');
  const uncheckedTokens = tokenResults.filter((r) => !r.tokenValid && !r.checked);
  // Trust pinning: a VALID token still only proves SOME authority countersigned
  // — anyone can run a TSA and mint any genTime. Only tokens from authorities
  // on the pinned TSA trust list anchor verified time below (roster membership,
  // certificate validity); a backdated capture around a revocation would need a
  // self-run TSA, and an unpinned token can no longer pull that off silently.
  const validWithPins = validTokens.map((r) => ({ result: r, pin: pinnedTsaFor(r.tsaFingerprints) }));
  const trustedTokens = validWithPins.filter((d) => d.pin !== null);
  const trustedNames = [...new Set(trustedTokens.map((d) => d.pin!.name))];
  const earliestTrustedUtc = trustedTokens.map((d) => d.result.genTimeUtc!).sort()[0] ?? null;
  if (manifest.timestampTokens.length > 0) {
    performed.push(`RFC 3161 countersignatures: ${validTokens.length}/${manifest.timestampTokens.length} verified (messageImprint ↔ this signature, TSTInfo digest, TSA signature, chain links, validity at genTime)`);
  }
  if (trustedTokens.length > 0) {
    performed.push(`countersigning authority on the pinned TSA trust list: ${trustedNames.join(', ')} — its time anchors identity and validity evaluation`);
  }
  if (validTokens.length > trustedTokens.length) {
    notPerformed.push(
      `${validTokens.length - trustedTokens.length} valid token(s) from UNPINNED authorities — genuine tokens, but the operator is unvetted (anyone can run a timestamp server), so their genTime does not anchor roster or validity checks`,
    );
  }
  if (uncheckedTokens.length > 0) {
    notPerformed.push(
      `${uncheckedTokens.length} attached timestamp token(s) could not be evaluated by this verifier (${uncheckedTokens[0].reason ?? 'unsupported structure'}) — disclosed, never counted as failures`,
    );
  }

  // --- Signer key + chain mechanics. ---
  let signerPub: Uint8Array | null = null;
  let signerFingerprint: string | null = null;
  let certChain: { length: number; linksValid: boolean; reason: string | null; topSubject: string | null; checked: boolean };
  let signerCert: NonNullable<VerificationReport['c2pa']>['signerCert'] = null;
  try {
    const leaf = parseCertificate(manifest.certDer);
    if (leaf.keyAlg.kind === 'ec') {
      signerPub = leaf.keyAlg.point;
      signerFingerprint = bytesToHex(sha256(signerPub));
    }
    const pinned = pinnedSignerFor(manifest.certChain.map((c) => bytesToHex(sha256(c))));
    signerCert = {
      subjectCN: leaf.subjectCN,
      subjectOrg: leaf.subjectOrg,
      issuerCN: leaf.issuerCN,
      issuerOrg: leaf.issuerOrg,
      serialHex: bytesToHex(leaf.serial[0] === 0 && leaf.serial.length > 1 ? leaf.serial.subarray(1) : leaf.serial),
      anchor: pinned ? { name: pinned.name } : null,
      pqFingerprint: pqFingerprintFromCertExtensions(leaf.extensions),
    };
  } catch { /* unparseable leaf — chain verdict below fails closed */ }
  // The record's key is read from its own public key bytes, never from its
  // fingerprint label: a label is a string the record's author chose.
  //
  // Audit fix 5 (F3): compared against the key that VERIFIED the COSE
  // signature (the same light SPKI read verifyManifest uses), not the strict
  // parser's leaf. Before, a leaf the strict parser refuses (an unsupported
  // outer signature OID, a duplicated extension) or an RSA leaf left
  // signerFingerprint null, the comparison never ran, recordKeyMatchesLeaf
  // stayed null, and another person's genuine record carried into the file
  // showed their byline with no "Key mismatch" — the UI only refuses weight
  // on an explicit false. A record whose key is not the claim key is false.
  let recordKeyMatchesLeaf: boolean | null = null;
  if (telemetryRecord) {
    const claimKey = publicKeyFromCert(manifest.certDer);
    const claimKeyFp = claimKey?.kind === 'ec' ? bytesToHex(sha256(claimKey.point)) : null;
    try {
      const recordFp = bytesToHex(sha256(base64ToBytes(telemetryRecord.signer.publicKey)));
      recordKeyMatchesLeaf = claimKeyFp !== null && recordFp === claimKeyFp &&
        (signerFingerprint === null || recordFp === signerFingerprint);
    } catch {
      recordKeyMatchesLeaf = false;
    }
    performed.push(
      recordKeyMatchesLeaf
        ? 'the Source Kit record was signed by the same key that signed the manifest'
        : 'the Source Kit record inside this manifest was signed by a DIFFERENT key from the one that signed the manifest — a record made by another signer was carried into this file; its byline, place and time are not this signer\'s',
    );
  }
  // "Verified signing time" = pinned-authority time only. An unpinned TSA's
  // genTime is displayed for context but never anchors chain validity,
  // App Attest validity, or roster membership.
  const atMs = earliestTrustedUtc ? Date.parse(earliestTrustedUtc) : null;
  {
    const chain = verifyChain(manifest.certChain, [], atMs);
    certChain = { length: manifest.certChain.length, linksValid: chain.linksValid, reason: chain.reason, topSubject: chain.topSubject, checked: chain.checked };
  }
  // --- Trust axis: who vouches for this key lives
  // in the data model. The UI consumes report.signerTrust; a desk scripting
  // against verifyPhotoBytes gets the same amber. No resolver → disclosed
  // as unresolved, never silently green.
  let signerTrust: SignerTrust | null = null;
  if (signerFingerprint && opts?.trustResolver) {
    try {
      signerTrust = await opts.trustResolver({
        fingerprint: signerFingerprint,
        verifiedAtMs: atMs,
        orgChain: certChain && manifest.certChain.length > 1
          ? { linksValid: certChain.linksValid, topSubject: certChain.topSubject, issuer: null }
          : null,
      });
      performed.push(`signer trust resolved through outside anchors: ${signerTrust.tier}${signerTrust.tier === 'unknown' ? ' (nothing outside the file vouches for this key — the amber is in the data, not just the UI)' : ''}`);
    } catch {
      notPerformed.push('signer trust resolution FAILED (resolver threw) — stated, not hidden; treat the signer as unresolved');
    }
  } else if (signerFingerprint && !opts?.trustResolver) {
    notPerformed.push('signer trust — no resolver supplied by the caller; who vouches for this key is UNRESOLVED (the app supplies one; scripting callers should too)');
  }
  if (manifest.certChain.length > 1 && certChain) {
    if (certChain.linksValid) {
      performed.push(`certificate chain mechanics verified (${certChain.length} certs: signatures, name chaining, CA flags${atMs ? ', validity at verified signing time' : ''})`);
      notPerformed.push('the top of the chain is self-asserted — a valid chain proves structure, not that the named organization vouches for this key; confirm the CA out of band');
    } else if (!certChain.checked) {
      notPerformed.push(
        `certificate chain could not be evaluated by this verifier (${certChain.reason ?? 'unsupported structure'}) — disclosed, never counted as a failure`,
      );
    } else {
      performed.push('certificate chain verification FAILED — see warning');
    }
  }
  // --- Org identity assertion: binding ↔ claim and org ↔
  // x5chain-top cross-checks both run inside verifyManifest (the chain top is
  // read from the protected-header order, so the check survives chains that
  // full verification can't order). Four honest outcomes — a cross-check
  // that could not run is reported as unproven, never silently skipped.
  // Identity vouches for key custody, NEVER for truth.
  if (result.identity?.present) {
    const id = result.identity;
    if (!id.telemetryHashMatches) {
      performed.push('org identity assertion FAILED — its telemetry binding reference does not match the claim; the assertion proves nothing here');
    } else if (id.orgMatchesChainTop === true) {
      performed.push(`org identity assertion verified: "${id.org}" countersigned this claim (binding matches the claim's telemetry hash, and the named org matches the chain top subject "${id.chainTopName}") — proves WHICH org credential produced the file, never that its contents are true`);
    } else if (id.orgMatchesChainTop === false) {
      performed.push(`org identity assertion names "${id.org}" but the chain top is "${id.chainTopName}" — MISMATCH, treat the assertion as unproven`);
    } else {
      performed.push(`org identity assertion is bound to this claim, but the org name could not be cross-checked against the certificate chain${id.chainTopName === null ? ' (top certificate unparseable or absent)' : ' (the assertion names no org)'} — treat as unproven`);
    }
    notPerformed.push('identity is not truthfulness: a verified org identity vouches for key custody — the content still stands or falls on the integrity and custody checks above');
  }

  if (atMs === null) {
    notPerformed.push('certificate validity windows not checked (no pinned-authority timestamp to check them against)');
  }

  // --- App Attest: real offline verification, never a presence check. ---
  // The capture assertion names a media hash; on the JPEG and PNG paths
  // that is exactly the hard binding's own hash, so the two are compared.
  // The BMFF path binds by box exclusion instead and has no whole-file
  // hash to compare against — the assertion is still verified, and the
  // report says the cross-check was not available.
  const appAttest = verifyAppAttestAssertion(
    manifest.appAttestAssertion,
    signerPub,
    manifest.hashData?.alg === 'sha256' ? manifest.hashData.hash : null,
  );
  performed.push(...appAttest.checksPerformed);

  // An update chain carries several manifests. The asset-hash VERDICT rests
  // on the active (last) one per the C2PA rule, but every earlier manifest is
  // evaluated and reported — never silently skipped. An earlier manifest
  // whose asset hash no longer matches is normal (update chains exist to
  // record edits); one whose claim-referenced assertion hashes no longer
  // match the store is NOT: the credentials as presented are internally
  // inconsistent (a post-signing box edit, or a defective update that rewrote
  // an assertion without updating the earlier claim's reference — the
  // c2pa-org E-uri defect family). c2pa-rs flags the store invalid on
  // exactly this condition for any manifest in the chain; matching that, it
  // bars INTACT here. (Caveat: a store using C2PA redaction removes boxes by
  // design; no public-testfile uses redaction — if a redacted store ever
  // surfaces, its earlier manifest reports the inconsistency and the
  // disclosure text states the facts, which stays honest.)
  let chainDefect: string | null = null;
  if (manifest.manifestCount > 1) {
    performed.push(`store contains ${manifest.manifestCount} manifests — the asset verdict rests on the active (most recent) one per the C2PA update-chain rule; every manifest's signature and assertion binding is still checked`);
    const chain = parseManifestChain(storePayload);
    if (!chain) {
      notPerformed.push('earlier manifests in this update chain could not be parsed for evaluation');
    } else {
      chain.manifests.forEach((m, i) => {
        if (i === chain.manifests.length - 1) return; // active manifest — fully verified above
        if (!m) {
          performed.push(`update chain: manifest ${i + 1}/${chain.manifests.length} could not be parsed — invalid credentials for that manifest`);
          return;
        }
        const r = verifyManifest(bytes, m);
        const sig = r.signatureValid === true
          ? 'signature valid'
          : r.signatureValid === false
            ? 'SIGNATURE INVALID'
            : `signature not checked (${r.alg ?? 'unknown'} — alg unsupported by this build)`;
        const asset = r.assetHashMatches
          ? 'asset hash matches the file as it stands'
          : r.assetHashFailure === 'void-binding'
            ? 'asset binding is VOID — integrity unproven for this manifest (defective credentials, not proven tamper)'
            : 'asset hash does not match — the media was edited after this manifest (expected in an update chain)';
        const assertions = r.claimAssertionsMatch ? '' : ', ASSERTION HASHES MISMATCH';
        // Reference semantics (c2pa-rs, confirmed against the oracle on the
        // c2pa-org public-testfiles): an update chain validates the COSE
        // signature of the ACTIVE manifest only — the active claim re-binds
        // the chain — but validates claim-referenced assertion hashes for
        // EVERY manifest (E-uri-CIE-sig-CA is flagged on the old manifest;
        // CIE-sig-CA, whose old claim was altered, is not flagged on the old
        // signature). An old signature failure is still reported verbatim in
        // the line above; it does not bar INTACT. An old assertion-hash
        // mismatch does.
        if (!r.claimAssertionsMatch) chainDefect = `manifest ${i + 1} ("${m.manifestLabel}") claim-referenced assertion hashes no longer match the store`;
        performed.push(`update chain: manifest ${i + 1}/${chain.manifests.length} ("${m.manifestLabel}") — ${sig}, ${asset}${assertions}`);
      });
    }
  }

  // Revocation is deliberately not performed anywhere (offline verification).
  notPerformed.push('revocation (OCSP/CRL) — verification is fully offline; ask the issuing org about a cert\'s current status');

  let recomputed: string | null = null;
  try {
    recomputed = recomputeClean();
  } catch { /* verdict below still stands on the hard-binding hash */ }

  let verdict: VerdictCode;
  if (result.signatureValid === false || !result.claimAssertionsMatch) verdict = 'SIGNATURE_INVALID';
  else if (inner && !inner.signatureValid) verdict = 'SIGNATURE_INVALID';
  // An earlier manifest in the update chain whose signature or assertion
  // binding no longer holds: the store as presented is internally
  // inconsistent. Defective-or-tampered credentials → SIGNATURE_INVALID,
  // never CONTENT_MODIFIED (the media bytes are not what failed).
  else if (chainDefect !== null) verdict = 'SIGNATURE_INVALID';
  // A void binding is NOT proven tamper — the manifest's own exclusion
  // declaration exempts the hash input, so the credentials prove nothing
  // about the media. It lands as SIGNATURE_INVALID (defective credentials),
  // never CONTENT_MODIFIED.
  else if (!result.assetHashMatches && result.assetHashFailure === 'void-binding') verdict = 'SIGNATURE_INVALID';
  else if (!result.assetHashMatches) verdict = 'CONTENT_MODIFIED';
  // The signature could not be CHECKED (COSE alg this build doesn't verify):
  // nothing above proved tamper, but INTACT requires a verified signature —
  // UNSUPPORTED is the honest middle, with the alg named in checksNotPerformed.
  else if (result.signatureValid === null) verdict = 'UNSUPPORTED';
  else verdict = 'INTACT';

  return {
    verdict,
    record: telemetryRecord,
    c2pa: {
      // Normalized at parse time (v1 claim_generator string; v2
      // claim_generator_info map/array → "name/version") — an SDK-sealed
      // file must not render as generator-less.
      generator: manifest.claimGenerator,
      claimVersion: manifest.claimVersion,
      alg: result.alg,
      claimAssertionsMatch: result.claimAssertionsMatch,
      assetHashFailure: result.assetHashFailure,
      hasVerifyTelemetry: telemetryRecord !== null,
      signerFingerprint,
      certChain: certChain ?? null,
      appAttest,
      pq: { claim: claimPq, record: recordPq },
      signerCert,
      recordKeyMatchesLeaf,
      timestamps: {
        present: manifest.timestampTokens.length,
        valid: validTokens.length,
        trusted: trustedTokens.length,
        unchecked: uncheckedTokens.length,
        trustedNames,
        earliestValidUtc,
        earliestTrustedUtc,
        tsaNames,
        failures,
      },
    },
    checks: {
      manifestFound: true,
      signatureValid: result.signatureValid,
      fingerprintMatches: inner ? inner.fingerprintMatches : null,
      // void-binding → null (integrity UNPROVEN), never false (proven tamper)
      assetHashMatches: result.assetHashFailure === 'void-binding' ? null : result.assetHashMatches,
      recomputedSha256: recomputed,
    },
    checksPerformed: performed,
    checksNotPerformed: notPerformed,
    signerTrust,
    pqStatus,
  };
}

export async function verifyWithSidecarBytes(
  mediaBytes: Uint8Array,
  record: AttestationRecord,
  opts?: VerifyOptions
): Promise<VerificationReport> {
  if (!isAttestationRecord(record)) {
    return { verdict: 'SIGNATURE_INVALID', record: null, checks: { ...noChecks, manifestFound: true }, ...NO_EXTRAS };
  }

  const rec = verifyRecordSignature(record);
  const { signatureValid, fingerprintMatches } = rec;

  const recomputed = sha256Hex(mediaBytes);
  const assetHashMatches = recomputed === record.asset.sha256;

  let verdict: VerdictCode;
  if (!signatureValid) verdict = 'SIGNATURE_INVALID';
  else if (!assetHashMatches) verdict = 'CONTENT_MODIFIED';
  else verdict = 'INTACT';

  // Trust axis on the legacy path too — legacy records
  // carry a signer fingerprint; a supplied resolver gets its say.
  let legacyTrust: SignerTrust | null = null;
  const legacyNotPerformed = [
    'signer identity — legacy manifests carry no chain to evaluate; the signing key is self-asserted',
    'trusted time — legacy manifests carry no RFC 3161 countersignature',
  ];
  if (opts?.trustResolver && record.signer?.fingerprint) {
    try {
      legacyTrust = await opts.trustResolver({
        fingerprint: record.signer.fingerprint, verifiedAtMs: null, orgChain: null,
      });
    } catch {
      legacyNotPerformed.push('signer trust resolution FAILED (resolver threw) — signer unresolved');
    }
  } else if (!opts?.trustResolver) {
    legacyNotPerformed.push('signer trust — no resolver supplied by the caller; who vouches for this key is UNRESOLVED');
  }

  return {
    verdict,
    record,
    checks: {
      manifestFound: true,
      signatureValid,
      fingerprintMatches,
      assetHashMatches,
      recomputedSha256: recomputed,
    },
    checksPerformed: [
      'record signature verified against the embedded public key',
      'media re-hashed and compared to the signed hash',
      ...pqPerformedLines(rec.pq),
    ],
    checksNotPerformed: [...legacyNotPerformed, ...pqAbsentLines(pqStatusFor(null, rec.pq, false, record))],
    signerTrust: legacyTrust,
    pqStatus: pqStatusFor(null, rec.pq, false, record),
  };
}

/** One-line, plain-English verdict text used across the UI. */
export function verdictHeadline(verdict: VerdictCode): string {
  switch (verdict) {
    case 'INTACT':
      return 'Signature valid — media unchanged since signing';
    case 'CONTENT_MODIFIED':
      return 'Media altered after signing';
    case 'SIGNATURE_INVALID':
      return 'Attestation signature invalid';
    case 'NO_ATTESTATION':
      return 'No attestation found';
    case 'NOT_JPEG':
      return 'Embedded photo attestation requires a JPEG or PNG';
    case 'NOT_BMFF':
      return 'Embedded attestation requires an MP4/MOV/M4A file';
    case 'UNSUPPORTED':
      return 'Manifest uses a structure this build cannot check';
    case 'UNREADABLE':
      return 'File could not be read';
  }
}
