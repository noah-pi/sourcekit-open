// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Archive re-anchoring (RFC 4998-style evidence records), pure half.
 *
 * Why. The per-capture OpenTimestamps anchor (otsQueue.ts) commits to the
 * signed PAYLOAD digest: it proves the record's content existed by a block,
 * but not that either signature did. Once P-256 falls, a forger can sign any
 * old payload, and only proof that the ML-DSA and ECDSA signatures existed
 * before the break separates the genuine record from the forgery. So the
 * device periodically builds a Merkle tree over FULL records (payload plus
 * both signatures), anchors the root in Bitcoin through the same OTS
 * calendars, and keeps each record's inclusion path. The App Attest
 * attestation object rides the same trees, so its age can be shown too.
 *
 * Hashes (all SHA-256):
 *   leaf    = H(0x00 || tag || 0x00 || H(content))
 *               tag 'verify.app/archive-leaf/record-v1'     content = recordLeafContent(record)
 *               tag 'verify.app/archive-leaf/app-attest-v1' content = attestation object bytes
 *   node    = H(0x01 || left || right)
 *   anchor  = H('verify.app/archive-root-v1' || 0x00 || root || u32be(treeSize))
 * The 0x00 / 0x01 prefixes keep a leaf from ever equalling an interior node
 * (the second-preimage trick of presenting a node as a leaf), and the tags
 * keep a record leaf from equalling an attestation leaf. The tree shape is
 * RFC 6962's (split at the largest power of two below n); no node is ever
 * duplicated, so the Bitcoin CVE-2012-2459 ambiguity cannot arise. The
 * digest given to the calendars is `anchor`, so a receipt made for any other
 * protocol's 32 bytes does not verify here.
 *
 * A verifier never takes a leaf hash on trust: it recomputes the leaf from
 * the record (or attestation bytes) it holds, walks the path, recomputes the
 * anchor digest, and only then asks whether a receipt commits to it.
 */

import { sha256 } from '@noble/hashes/sha256';
import { bytesToBase64, bytesToHex, base64ToBytes, concatBytes, hexToBytes, utf8ToBytes } from './bytes';
import { canonicalize, type JsonValue } from './canonical';
import { mergeUpgradedTimestamp, parseOtsReceipt, verifyOtsReceipt, type OtsVerification } from './ots';
import type { OtsSubmitResult } from './otsClient';
import { signedPayload, type AttestationRecord, type OtsSubmission } from '../provenance/manifest';

export const ARCHIVE_ANCHOR_FORMAT = 'sourcekit-archive-anchor/1';
const TAG_RECORD = 'verify.app/archive-leaf/record-v1';
const TAG_APP_ATTEST = 'verify.app/archive-leaf/app-attest-v1';
const ROOT_DOMAIN = 'verify.app/archive-root-v1';
/** A path longer than this cannot come from a tree this app builds (2^40 leaves). */
const MAX_PATH = 40;

export type ArchiveLeafKind = 'record' | 'app-attest';

/**
 * What a record leaf commits to: the signed payload and BOTH signatures
 * over it. Post-signing additions (ots receipts, stereo sections) are left
 * out exactly as the signed payload leaves them out, so the leaf of the
 * vault copy equals the leaf of the copy embedded in the delivered file.
 * Null for a record with no classical signature (nothing to anchor).
 */
export function recordLeafContent(record: AttestationRecord): Uint8Array | null {
  if (typeof record.signature !== 'string' || record.signature.length === 0) return null;
  const content = {
    v: 1,
    payload: signedPayload(record),
    signature: record.signature,
    pqSignature: typeof record.pqSignature === 'string' ? record.pqSignature : null,
  };
  // JSON round-trip drops undefined members, as the vault's own storage does.
  return utf8ToBytes(canonicalize(JSON.parse(JSON.stringify(content)) as JsonValue));
}

function leafHash(tag: string, content: Uint8Array): Uint8Array {
  return sha256(concatBytes(new Uint8Array([0x00]), utf8ToBytes(tag), new Uint8Array([0x00]), sha256(content)));
}

export function recordLeafHash(record: AttestationRecord): Uint8Array | null {
  const content = recordLeafContent(record);
  return content ? leafHash(TAG_RECORD, content) : null;
}

export function attestationLeafHash(attestationObject: Uint8Array): Uint8Array {
  return leafHash(TAG_APP_ATTEST, attestationObject);
}

export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concatBytes(new Uint8Array([0x01]), left, right));
}

function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** RFC 6962 Merkle tree hash over leaf hashes. Throws on an empty tree. */
export function merkleRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) throw new Error('archive tree needs at least one leaf');
  if (leaves.length === 1) return leaves[0];
  const k = splitPoint(leaves.length);
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

export interface PathStep {
  /** Where the sibling sits relative to the running hash. */
  side: 'left' | 'right';
  hash: string;
}

/** Inclusion path for leaf `index`, leaf-to-root. */
export function inclusionPath(leaves: Uint8Array[], index: number): PathStep[] {
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) throw new Error('leaf index out of range');
  if (leaves.length === 1) return [];
  const k = splitPoint(leaves.length);
  if (index < k) {
    return [...inclusionPath(leaves.slice(0, k), index), { side: 'right', hash: bytesToHex(merkleRoot(leaves.slice(k))) }];
  }
  return [...inclusionPath(leaves.slice(k), index - k), { side: 'left', hash: bytesToHex(merkleRoot(leaves.slice(0, k))) }];
}

/** Root reached from `leaf` along `path`, or null when the path is malformed. */
export function rootFromPath(leaf: Uint8Array, path: readonly PathStep[]): Uint8Array | null {
  if (!Array.isArray(path) || path.length > MAX_PATH) return null;
  let h = leaf;
  for (const step of path) {
    if (!step || (step.side !== 'left' && step.side !== 'right') || typeof step.hash !== 'string' || !/^[0-9a-f]{64}$/.test(step.hash)) return null;
    const sib = hexToBytes(step.hash);
    h = step.side === 'left' ? nodeHash(sib, h) : nodeHash(h, sib);
  }
  return h;
}

/** The 32 bytes the calendars timestamp for a tree. */
export function anchorDigest(root: Uint8Array, treeSize: number): Uint8Array {
  if (!Number.isInteger(treeSize) || treeSize < 1 || treeSize > 0xffffffff) throw new Error('tree size out of range');
  const size = new Uint8Array([(treeSize >>> 24) & 0xff, (treeSize >>> 16) & 0xff, (treeSize >>> 8) & 0xff, treeSize & 0xff]);
  return sha256(concatBytes(utf8ToBytes(ROOT_DOMAIN), new Uint8Array([0x00]), root, size));
}

/** One item's evidence: its path to a root, and that root's OTS receipts. */
export interface ArchiveInclusionProof {
  format: typeof ARCHIVE_ANCHOR_FORMAT;
  leafKind: ArchiveLeafKind;
  leafIndex: number;
  treeSize: number;
  path: PathStep[];
  /** Hex root of the tree (informational: the verifier recomputes it). */
  root: string;
  /** When the device built the tree (device-reported). */
  builtAt: string;
  /** OTS receipts over anchorDigest(root, treeSize). */
  receipts: OtsSubmission[];
}

export type ArchiveAnchorVerdict =
  /** A receipt is Bitcoin-attested (and, when a header was given, bound to it). */
  | { state: 'confirmed'; blockHeight: number; blockBindingChecked: boolean; root: string }
  /** The path holds and a calendar promised, but no Bitcoin attestation yet. */
  | { state: 'pending'; root: string }
  /** Nothing here proves the item was anchored. */
  | { state: 'invalid'; reason: string };

/**
 * Checks that `leaf` (recomputed by the caller from what it holds) is
 * committed by the proof's tree, and that a receipt commits to that tree's
 * anchor digest. `blockHeaders` maps a height to its verified 80-byte header
 * (otsClient.fetchVerifiedBlockHeader); without one a Bitcoin attestation
 * reads as confirmed with the block binding unchecked, and says so.
 */
function verifyLeafAgainstProof(
  leaf: Uint8Array,
  kind: ArchiveLeafKind,
  proof: ArchiveInclusionProof,
  blockHeaders?: ReadonlyMap<number, Uint8Array>,
): ArchiveAnchorVerdict {
  if (!proof || proof.format !== ARCHIVE_ANCHOR_FORMAT) return { state: 'invalid', reason: 'not an archive anchor proof' };
  if (proof.leafKind !== kind) return { state: 'invalid', reason: `proof is for a ${proof.leafKind} leaf, not a ${kind} leaf` };
  if (!Number.isInteger(proof.treeSize) || proof.treeSize < 1) return { state: 'invalid', reason: 'tree size is not a positive integer' };
  const root = rootFromPath(leaf, proof.path);
  if (!root) return { state: 'invalid', reason: 'inclusion path is malformed' };
  const rootHex = bytesToHex(root);
  if (typeof proof.root === 'string' && proof.root !== rootHex) {
    return { state: 'invalid', reason: 'the path does not lead from this item to the stated root' };
  }
  const digest = anchorDigest(root, proof.treeSize);
  let pending = false;
  let best: { height: number; checked: boolean } | null = null;
  const reasons: string[] = [];
  for (const r of Array.isArray(proof.receipts) ? proof.receipts : []) {
    let raw: Uint8Array;
    try {
      raw = base64ToBytes(r.receipt);
    } catch {
      reasons.push('a receipt is not base64');
      continue;
    }
    // The receipt's own height decides which header to bind against.
    const first: OtsVerification = verifyOtsReceipt(raw, digest);
    if (!first.receiptValid) {
      reasons.push(first.reason ?? 'receipt invalid');
      continue;
    }
    if (first.state === 'pending') {
      pending = true;
      continue;
    }
    const height = first.blockHeight!;
    const header = blockHeaders?.get(height);
    if (header) {
      const bound = verifyOtsReceipt(raw, digest, header);
      if (bound.blockBindingValid !== true) {
        reasons.push(bound.reason ?? 'receipt does not match the block header');
        continue;
      }
      if (!best || !best.checked || height < best.height) best = { height, checked: true };
    } else if (!best || (!best.checked && height < best.height)) {
      best = { height, checked: false };
    }
  }
  if (best) return { state: 'confirmed', blockHeight: best.height, blockBindingChecked: best.checked, root: rootHex };
  if (pending) return { state: 'pending', root: rootHex };
  return { state: 'invalid', reason: reasons[0] ?? 'no receipt commits to this tree' };
}

/** A record (as held: signatures included) against its archive anchor proof. */
export function verifyRecordArchiveAnchor(
  record: AttestationRecord,
  proof: ArchiveInclusionProof,
  blockHeaders?: ReadonlyMap<number, Uint8Array>,
): ArchiveAnchorVerdict {
  const leaf = recordLeafHash(record);
  if (!leaf) return { state: 'invalid', reason: 'record carries no signature to anchor' };
  return verifyLeafAgainstProof(leaf, 'record', proof, blockHeaders);
}

/** An App Attest attestation object (raw CBOR bytes, or its base64) against its proof. */
export function verifyAttestationArchiveAnchor(
  attestationObject: Uint8Array | string,
  proof: ArchiveInclusionProof,
  blockHeaders?: ReadonlyMap<number, Uint8Array>,
): ArchiveAnchorVerdict {
  const bytes = typeof attestationObject === 'string' ? base64ToBytes(attestationObject) : attestationObject;
  return verifyLeafAgainstProof(attestationLeafHash(bytes), 'app-attest', proof, blockHeaders);
}

/** Counts for the Settings line. */
export interface ArchiveAnchorCounts {
  /** Signed captures in the collection. */
  captures: number;
  /** In a tree with a Bitcoin-attested receipt. */
  anchored: number;
  /** In a tree the calendars accepted, awaiting Bitcoin. */
  pending: number;
  /** Not yet in a tree the calendars accepted. */
  notSubmitted: number;
}

/** "3 captures not yet anchored", or null when there is nothing to say. */
export function archiveAnchorLine(c: ArchiveAnchorCounts): string | null {
  if (c.captures === 0) return null;
  const open = c.captures - c.anchored;
  if (open <= 0) return c.captures === 1 ? 'Your capture is anchored' : `All ${c.captures} captures anchored`;
  return `${open} ${open === 1 ? 'capture' : 'captures'} not yet anchored`;
}

// ---------------------------------------------------------------------------
// Device side: batches, submission, retries, counts (I/O injected; wired in
// archiveAnchorStore.ts)
// ---------------------------------------------------------------------------

export interface StoredLeaf {
  kind: ArchiveLeafKind;
  /** Record id, or 'app-attest:' + SHA-256 hex of the attestation object. */
  ref: string;
  /** Leaf hash, hex. */
  leaf: string;
}

export interface StoredBatch {
  id: string;
  builtAt: string;
  treeSize: number;
  root: string;
  digestHex: string;
  leaves: StoredLeaf[];
  submissions: OtsSubmission[];
}

export interface StoredArchive {
  v: 1;
  batches: StoredBatch[];
}

export interface ArchiveAnchorDeps {
  /** The stored archive; null when none exists; 'locked' when it exists but cannot be read now. */
  load(): Promise<StoredArchive | null | 'locked'>;
  save(archive: StoredArchive): Promise<void>;
  /** Ids of every item in the collection. */
  listRecordIds(): Promise<string[]>;
  getRecord(id: string): Promise<AttestationRecord | null>;
  /** The device's App Attest attestation object (base64), when it has one. */
  attestation(): Promise<string | null>;
  submit(digest: Uint8Array): Promise<OtsSubmitResult[]>;
  fetchUpgrade(commitmentHex: string, calendar: string): Promise<Uint8Array | null>;
  enabled(): boolean;
  now(): string;
}

export interface ArchiveAnchorer {
  runPass(): Promise<{ newBatch: number; confirmed: number } | null>;
  counts(): Promise<ArchiveAnchorCounts | null>;
  proofForRecord(id: string): Promise<ArchiveInclusionProof | null>;
  proofForAttestation(attestationBase64: string): Promise<ArchiveInclusionProof | null>;
}

function attestationRef(attestationBase64: string): string {
  return 'app-attest:' + bytesToHex(sha256(base64ToBytes(attestationBase64)));
}

function isConfirmed(b: StoredBatch): boolean {
  return b.submissions.some((s) => s.state === 'confirmed');
}

function toPending(results: OtsSubmitResult[], at: string): OtsSubmission[] {
  return results.map((r) => ({ calendar: r.calendar, receipt: bytesToBase64(r.receipt), state: 'pending' as const, submittedAt: at }));
}

export function createArchiveAnchorer(deps: ArchiveAnchorDeps): ArchiveAnchorer {
  let running: Promise<{ newBatch: number; confirmed: number } | null> | null = null;

  async function upgrade(batch: StoredBatch): Promise<boolean> {
    const digest = hexToBytes(batch.digestHex);
    if (batch.submissions.length === 0) {
      const results = await deps.submit(digest).catch(() => [] as OtsSubmitResult[]);
      if (results.length === 0) return false;
      batch.submissions = toPending(results, deps.now());
      return true;
    }
    let changed = false;
    batch.submissions = await Promise.all(
      batch.submissions.map(async (s): Promise<OtsSubmission> => {
        if (s.state !== 'pending') return s;
        try {
          const stored = base64ToBytes(s.receipt);
          const commitment = parseOtsReceipt(stored)?.attestations.find((a) => a.kind === 'pending')?.msgHex;
          if (!commitment) return s;
          const up = await deps.fetchUpgrade(commitment, s.calendar);
          if (!up) return s;
          // Re-validated against THIS batch's digest: a continuation for
          // another tree cannot be spliced on.
          const merged = mergeUpgradedTimestamp(stored, up, digest);
          const height = merged ? parseOtsReceipt(merged)?.attestations.find((a) => a.kind === 'bitcoin')?.blockHeight : undefined;
          if (!merged || !height) return s;
          changed = true;
          return { ...s, receipt: bytesToBase64(merged), state: 'confirmed', blockHeight: height, confirmedAt: deps.now() };
        } catch {
          return s;
        }
      }),
    );
    return changed;
  }

  async function pass(): Promise<{ newBatch: number; confirmed: number } | null> {
    if (!deps.enabled()) return null;
    const loaded = await deps.load();
    if (loaded === 'locked') return null;
    const archive: StoredArchive = loaded ?? { v: 1, batches: [] };
    let dirty = false;
    let confirmed = 0;
    for (const b of archive.batches) {
      if (isConfirmed(b)) continue;
      if (await upgrade(b)) dirty = true;
      if (isConfirmed(b)) confirmed++;
    }

    const known = new Set(archive.batches.flatMap((b) => b.leaves.map((l) => l.ref)));
    const leaves: StoredLeaf[] = [];
    for (const id of await deps.listRecordIds()) {
      if (known.has(id)) continue;
      const rec = await deps.getRecord(id).catch(() => null);
      const leaf = rec ? recordLeafHash(rec) : null;
      // Unreadable now (locked) or unsigned: not marked, tried again next pass.
      if (leaf) leaves.push({ kind: 'record', ref: id, leaf: bytesToHex(leaf) });
    }
    const att = await deps.attestation().catch(() => null);
    if (att && leaves.length > 0) {
      // Rides with captures: the first tree after the attestation exists
      // carries it, so its age is provable from the first sealed capture on.
      const ref = attestationRef(att);
      if (!known.has(ref)) leaves.push({ kind: 'app-attest', ref, leaf: bytesToHex(attestationLeafHash(base64ToBytes(att))) });
    }
    let newBatch = 0;
    if (leaves.length > 0) {
      const hashes = leaves.map((l) => hexToBytes(l.leaf));
      const root = merkleRoot(hashes);
      const digest = anchorDigest(root, hashes.length);
      const builtAt = deps.now();
      const results = await deps.submit(digest).catch(() => [] as OtsSubmitResult[]);
      archive.batches.push({
        id: bytesToHex(digest).slice(0, 16),
        builtAt,
        treeSize: hashes.length,
        root: bytesToHex(root),
        digestHex: bytesToHex(digest),
        leaves,
        submissions: toPending(results, builtAt),
      });
      newBatch = leaves.filter((l) => l.kind === 'record').length;
      dirty = true;
    }
    if (dirty) await deps.save(archive);
    return { newBatch, confirmed };
  }

  async function proofFor(ref: string, kind: ArchiveLeafKind): Promise<ArchiveInclusionProof | null> {
    const loaded = await deps.load().catch(() => null);
    if (!loaded || loaded === 'locked') return null;
    for (const b of loaded.batches) {
      const i = b.leaves.findIndex((l) => l.ref === ref && l.kind === kind);
      if (i < 0) continue;
      if (kind === 'record') {
        // Hand out a proof only for the record as held now: a leaf that no
        // longer matches would be an anchor for something else.
        const rec = await deps.getRecord(ref).catch(() => null);
        const now = rec ? recordLeafHash(rec) : null;
        if (!now || bytesToHex(now) !== b.leaves[i].leaf) return null;
      }
      const hashes = b.leaves.map((l) => hexToBytes(l.leaf));
      return {
        format: ARCHIVE_ANCHOR_FORMAT,
        leafKind: kind,
        leafIndex: i,
        treeSize: b.treeSize,
        path: inclusionPath(hashes, i),
        root: b.root,
        builtAt: b.builtAt,
        receipts: b.submissions,
      };
    }
    return null;
  }

  return {
    runPass() {
      if (!running) {
        running = pass()
          .catch(() => null)
          .finally(() => { running = null; });
      }
      return running;
    },
    async counts() {
      const loaded = await deps.load().catch(() => 'locked' as const);
      if (loaded === 'locked') return null;
      const ids = await deps.listRecordIds().catch(() => null);
      if (!ids) return null;
      const state = new Map<string, 'anchored' | 'pending'>();
      for (const b of loaded?.batches ?? []) {
        const s = isConfirmed(b) ? 'anchored' : b.submissions.length > 0 ? 'pending' : null;
        if (!s) continue;
        for (const l of b.leaves) if (l.kind === 'record') state.set(l.ref, s);
      }
      let anchored = 0;
      let pending = 0;
      for (const id of ids) {
        const s = state.get(id);
        if (s === 'anchored') anchored++;
        else if (s === 'pending') pending++;
      }
      return { captures: ids.length, anchored, pending, notSubmitted: ids.length - anchored - pending };
    },
    proofForRecord(id) {
      return proofFor(id, 'record');
    },
    proofForAttestation(attestationBase64) {
      return proofFor(attestationRef(attestationBase64), 'app-attest');
    },
  };
}

